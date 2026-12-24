from __future__ import annotations

import hashlib
import importlib.util
import csv
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier


REPOSITORY = Path(__file__).resolve().parents[2]
FIRMWARE_SCRIPT_DIR = REPOSITORY / "firmware/scripts"
FIRMWARE_TEST_DIR = FIRMWARE_SCRIPT_DIR / "tests"
for import_directory in (FIRMWARE_SCRIPT_DIR, FIRMWARE_TEST_DIR):
    if str(import_directory) not in sys.path:
        sys.path.insert(0, str(import_directory))

import ota_release_common  # noqa: E402
from ota_release_common import (  # noqa: E402
    canonical_json,
    create_release_bundle,
    sign_manifest_tbs,
    sign_release_attestation,
    sign_trusted_builder_attestation,
    sign_trusted_builder_authority_policy,
)
from factory_nvs_semantics import parse_factory_plaintext_nvs  # noqa: E402
from product_trust_anchor import (  # noqa: E402
    ProductTrustAnchorError,
    factory_identity_authority_from_public_key,
    generated_product_trust_anchor_header,
    product_trust_anchor_from_der,
)
from validate_factory_bundle import (  # noqa: E402
    BundleValidationError,
    validate_board_tls_profile,
)
from production_build_contract import BUILD_OUTPUT_FILES  # noqa: E402
from factory_dry_run_common import FactoryDryRunError  # noqa: E402
from factory_release_binding import _factory_flash_plan_bindings  # noqa: E402
import check_factory_inputs as factory_inputs_checker  # noqa: E402
import prepare_factory_bundle as factory_bundle_preparer  # noqa: E402
import prepare_factory_dry_run as factory_dry_run_preparer  # noqa: E402
from test_ota_release import (  # noqa: E402
    TEST_BUILD_ARTIFACTS,
    TEST_PLATFORMIO,
    TEST_SOURCE_MANIFEST,
    TEST_TOOLCHAIN_MANIFEST,
    build_evidence,
    descriptor,
    esp_image,
    signed_sbv2_blob,
)
PREPARER = REPOSITORY / "firmware/scripts/prepare_factory_bundle.py"
VALIDATOR = REPOSITORY / "firmware/scripts/validate_factory_bundle.py"
PREFLIGHT = REPOSITORY / "firmware/scripts/check_factory_inputs.py"
DRY_RUN_PREPARER = REPOSITORY / "firmware/scripts/prepare_factory_dry_run.py"
DRY_RUN_VALIDATOR = REPOSITORY / "firmware/scripts/validate_factory_dry_run.py"
DRY_RUN_COMMON = REPOSITORY / "firmware/scripts/factory_dry_run_common.py"
ESPSECURE = (
    Path.home()
    / ".cache/rangelink-platformio/rangelink_production/penv/bin/espsecure"
)


def write_private(path: Path, value: bytes) -> None:
    path.write_bytes(value)
    path.chmod(0o600)


def pristine_esp32_efuse_summary() -> dict[str, object]:
    def field(
        name: str,
        value: object,
        raw: str,
        *,
        readable: bool = True,
        writeable: bool = True,
    ) -> dict[str, object]:
        return {
            "name": name,
            "value": value,
            "raw_value": raw,
            "readable": readable,
            "writeable": writeable,
        }

    result = {
        "MAC": field("MAC", "7C:DF:A1:23:45:67 (CRC 0x00 OK)", "0x7cdfa1234567"),
        "WAFER_VERSION_MAJOR": field("WAFER_VERSION_MAJOR", 3, "0x3"),
        "CODING_SCHEME": field(
            "CODING_SCHEME", "NONE (BLK1-3 len=256 bits)", "0x0"
        ),
        "FLASH_CRYPT_CNT": field("FLASH_CRYPT_CNT", 0, "0x00"),
        "FLASH_CRYPT_CONFIG": field("FLASH_CRYPT_CONFIG", 0, "0x0"),
        "SECURE_VERSION": field("SECURE_VERSION", 0, "0x0"),
        "RD_DIS": field("RD_DIS", 0, "0x0"),
        "WR_DIS": field("WR_DIS", 0, "0x0000"),
        "BLOCK1": field("BLOCK1", "00 " * 31 + "00", "0x" + "00" * 32),
        "BLOCK2": field("BLOCK2", "00 " * 31 + "00", "0x" + "00" * 32),
    }
    for name in (
        "ABS_DONE_0",
        "ABS_DONE_1",
        "DISABLE_DL_ENCRYPT",
        "DISABLE_DL_DECRYPT",
        "DISABLE_DL_CACHE",
        "JTAG_DISABLE",
        "CONSOLE_DEBUG_DISABLE",
        "DIS_CACHE",
        "UART_DOWNLOAD_DIS",
    ):
        result[name] = field(name, False, "0x0")
    return result


class FactoryProvisioningTests(unittest.TestCase):
    def test_factory_state_tool_source_closure_owns_ota_manifest_codec(
        self,
    ) -> None:
        self.assertIn(
            "firmware/lib/rangelink_production/src/lan_protocol.cpp",
            factory_bundle_preparer.STATE_TOOL_SOURCES,
        )
        self.assertIn(
            "firmware/lib/rangelink_production/src/signed_ota.cpp",
            factory_bundle_preparer.STATE_TOOL_SOURCES,
        )
        self.assertIn(
            "firmware/lib/rangelink_production/src/controller_challenge.cpp",
            factory_bundle_preparer.STATE_TOOL_SOURCES,
        )
        self.assertIn(
            "firmware/lib/rangelink_production/src/tls_identity_rotation.cpp",
            factory_bundle_preparer.STATE_TOOL_SOURCES,
        )
        self.assertNotIn(
            "firmware/lib/rangelink_production/src/signed_ota.cpp",
            factory_bundle_preparer.STATE_INSPECTOR_SOURCES,
        )

    @staticmethod
    def _schema3_preflight_evidence(firmware: bytes) -> dict[str, object]:
        records = {
            "bootloader": TEST_BUILD_ARTIFACTS["bootloader"],
            "partitions": TEST_BUILD_ARTIFACTS["partitions"],
            "bootApp0": TEST_BUILD_ARTIFACTS["bootApp0"],
            "firmware": firmware,
        }
        return {
            "schema": 4,
            "environment": "rangelink_production",
            "externallySecureBootSigned": False,
            "generatedInputs": {"sdkconfigSha256": "11" * 32},
            "executionEvidence": {
                "schema": 3,
                "flashPlan": [
                    {
                        "offset": offset,
                        "image": {
                            "name": filename,
                            "sha256": hashlib.sha256(records[record]).hexdigest(),
                            "size": len(records[record]),
                        },
                    }
                    for offset, filename, record in (
                        ("0x1000", "bootloader.bin", "bootloader"),
                        ("0x10000", "partitions.bin", "partitions"),
                        ("0x18000", "boot_app0.bin", "bootApp0"),
                        ("0x30000", "firmware.bin", "firmware"),
                    )
                ],
            },
            "artifacts": {
                name: {
                    "sha256": hashlib.sha256(value).hexdigest(),
                    "size": len(value),
                }
                for name, value in records.items()
                if name != "firmware"
            },
            "firmware": {
                "appSecureVersion": 1,
                "sha256": hashlib.sha256(firmware).hexdigest(),
                "size": len(firmware),
            },
        }

    def test_schema3_factory_flash_plan_is_bound_to_artifact_receipts(self) -> None:
        firmware = b"schema-3 factory application"
        evidence = self._schema3_preflight_evidence(firmware)
        bindings = _factory_flash_plan_bindings(evidence)
        self.assertEqual(set(bindings), {
            "bootloader.bin",
            "partitions.bin",
            "boot_app0.bin",
            "firmware.bin",
        })

        tampered = json.loads(json.dumps(evidence))
        tampered["executionEvidence"]["flashPlan"][3]["image"]["sha256"] = "00" * 32
        with self.assertRaises(FactoryDryRunError):
            _factory_flash_plan_bindings(tampered)

    def test_factory_preflight_consumes_exact_approved_build_output(self) -> None:
        firmware = b"schema-3 factory application"
        evidence = self._schema3_preflight_evidence(firmware)
        sdkconfig = (
            b"CONFIG_BOOTLOADER_APP_SECURE_VERSION=1\n"
            b"CONFIG_APP_SECURE_VERSION=1\n"
            b"CONFIG_SECURE_BOOT=y\n"
            b"CONFIG_SECURE_BOOT_V2_ENABLED=y\n"
            b"CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y\n"
            b"CONFIG_SECURE_FLASH_ENC_ENABLED=y\n"
            b"CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\n"
            b"CONFIG_NVS_ENCRYPTION=y\n"
            b"CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n"
        )
        evidence["generatedInputs"]["sdkconfigSha256"] = hashlib.sha256(
            sdkconfig
        ).hexdigest()
        with tempfile.TemporaryDirectory(prefix="rangelink-factory-preflight-") as root_value:
            root = Path(root_value)
            root.chmod(0o700)
            values = {name: b"fixture" for name in BUILD_OUTPUT_FILES}
            values.update(
                {
                    "boot_app0.bin": TEST_BUILD_ARTIFACTS["bootApp0"],
                    "bootloader.bin": TEST_BUILD_ARTIFACTS["bootloader"],
                    "firmware.bin": firmware,
                    "generated-sdkconfig": sdkconfig,
                    "partitions.bin": TEST_BUILD_ARTIFACTS["partitions"],
                    "production-build-contract.json": canonical_json(evidence),
                }
            )
            for name, value in values.items():
                write_private(root / name, value)
            evidence_sha256 = hashlib.sha256(
                values["production-build-contract.json"]
            ).hexdigest()
            artifacts = factory_inputs_checker.check_build(
                root,
                expected_build_evidence_sha256=evidence_sha256,
                expected_secure_version=1,
            )
            self.assertEqual(
                set(artifacts),
                {"bootloader.bin", "partitions.bin", "boot_app0.bin", "firmware.bin"},
            )

            write_private(root / "firmware.bin", b"changed after contract")
            with self.assertRaises(factory_inputs_checker.FactoryInputError):
                factory_inputs_checker.check_build(root)
            write_private(root / "firmware.bin", firmware)
            with self.assertRaises(factory_inputs_checker.FactoryInputError):
                factory_inputs_checker.check_build(root, expected_secure_version=2)
            with self.assertRaises(factory_inputs_checker.FactoryInputError):
                factory_inputs_checker.check_build(
                    root,
                    expected_build_evidence_sha256="00" * 32,
                )
            commented = sdkconfig.replace(
                b"CONFIG_SECURE_BOOT=y\n", b"# CONFIG_SECURE_BOOT=y\n"
            )
            commented_evidence = json.loads(json.dumps(evidence))
            commented_evidence["generatedInputs"][
                "sdkconfigSha256"
            ] = hashlib.sha256(commented).hexdigest()
            write_private(root / "generated-sdkconfig", commented)
            write_private(
                root / "production-build-contract.json",
                canonical_json(commented_evidence),
            )
            with self.assertRaises(factory_inputs_checker.FactoryInputError):
                factory_inputs_checker.check_build(root)
            write_private(root / "generated-sdkconfig", sdkconfig + b"# changed\n")
            write_private(
                root / "production-build-contract.json",
                canonical_json(evidence),
            )
            with self.assertRaises(factory_inputs_checker.FactoryInputError):
                factory_inputs_checker.check_build(root)
            write_private(root / "generated-sdkconfig", sdkconfig)
            write_private(root / "firmware.factory.bin", b"legacy merged image")
            with self.assertRaises(factory_inputs_checker.FactoryInputError):
                factory_inputs_checker.check_build(root)

    def test_bundle_validator_failure_leaves_no_final_destination(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-bundle-publish-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "board"
            stage.mkdir(mode=0o700)
            write_private(stage / "artifact.bin", b"staged")

            def reject() -> None:
                raise factory_bundle_preparer.FactoryPreparationError("rejected")

            with self.assertRaises(factory_bundle_preparer.FactoryPreparationError):
                factory_bundle_preparer._publish_validated_stage(
                    stage, final, parent, reject
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_bundle_racing_destination_is_not_replaced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-bundle-race-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "board"
            stage.mkdir(mode=0o700)
            write_private(stage / "artifact.bin", b"staged")

            def race() -> None:
                final.mkdir(mode=0o700)
                write_private(final / "winner.bin", b"racing-winner")

            with self.assertRaises(ota_release_common.OtaReleaseError):
                factory_bundle_preparer._publish_validated_stage(
                    stage, final, parent, race
                )
            self.assertEqual((final / "winner.bin").read_bytes(), b"racing-winner")
            self.assertTrue(stage.is_dir())

    def test_bundle_directory_symlink_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-bundle-link-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "board"
            outside = parent / "outside"
            stage.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            (stage / "linked-directory").symlink_to(outside, target_is_directory=True)

            with self.assertRaises(factory_bundle_preparer.FactoryPreparationError):
                factory_bundle_preparer._publish_validated_stage(
                    stage, final, parent, lambda: None
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO requires POSIX mkfifo")
    def test_bundle_special_file_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-bundle-special-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "board"
            stage.mkdir(mode=0o700)
            os.mkfifo(stage / "named-pipe", mode=0o600)

            with self.assertRaises(factory_bundle_preparer.FactoryPreparationError):
                factory_bundle_preparer._publish_validated_stage(
                    stage, final, parent, lambda: None
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_bundle_post_validation_mutation_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-bundle-mutation-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "board"
            stage.mkdir(mode=0o700)
            artifact = stage / "artifact.bin"
            write_private(artifact, b"before")
            original_status = artifact.stat()
            mutated = False

            def validate_then_mutate() -> None:
                nonlocal mutated
                artifact.write_bytes(b"mutate")
                os.utime(
                    artifact,
                    ns=(original_status.st_atime_ns, original_status.st_mtime_ns),
                )
                mutated = True

            with self.assertRaisesRegex(
                factory_bundle_preparer.FactoryPreparationError,
                "changed during semantic validation",
            ):
                factory_bundle_preparer._publish_validated_stage(
                    stage, final, parent, validate_then_mutate
                )
            self.assertTrue(mutated)
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_bundle_post_validation_insertion_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-bundle-insertion-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "board"
            outside = parent / "outside"
            stage.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            write_private(stage / "artifact.bin", b"before")

            def validate_then_insert() -> None:
                (stage / "inserted").symlink_to(outside, target_is_directory=True)

            with self.assertRaises(
                factory_bundle_preparer.FactoryPreparationError
            ):
                factory_bundle_preparer._publish_validated_stage(
                    stage, final, parent, validate_then_insert
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_dry_run_validator_failure_leaves_no_final_destination(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-dry-publish-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "plan"
            stage.mkdir(mode=0o700)
            write_private(stage / "plan.json", b"{}")

            def reject() -> None:
                raise factory_dry_run_preparer.FactoryDryRunError("rejected")

            with self.assertRaises(factory_dry_run_preparer.FactoryDryRunError):
                factory_dry_run_preparer._publish_validated_stage(
                    stage, final, parent, reject
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_dry_run_self_validator_command_carries_exact_builder_authority(self) -> None:
        stage = Path("/private/staged-dry-run")
        arguments = SimpleNamespace(
            flash_encryption_key=Path("/keys/flash.bin"),
            bundle=Path("/factory/board"),
            approved_release_bundle=Path("/release/ota0-v3"),
            approved_build_output=Path("/build/role1"),
            approved_signed_bootloader=Path("/release/bootloader.sbv2.bin"),
            ota_public_key=Path("/keys/ota.pem"),
            trusted_builder_authority_public_key=Path("/keys/builder.pem"),
            espsecure_resolved=Path("/tools/espsecure"),
        )
        self.assertEqual(
            factory_dry_run_preparer._validator_command(arguments, stage),
            [
                sys.executable,
                str(factory_dry_run_preparer.VALIDATOR),
                str(stage),
                "--flash-encryption-key",
                str(arguments.flash_encryption_key),
                "--factory-bundle",
                str(arguments.bundle),
                "--approved-release-bundle",
                str(arguments.approved_release_bundle),
                "--approved-build-output",
                str(arguments.approved_build_output),
                "--approved-signed-bootloader",
                str(arguments.approved_signed_bootloader),
                "--ota-public-key",
                str(arguments.ota_public_key),
                "--trusted-builder-authority-public-key",
                str(arguments.trusted_builder_authority_public_key),
                "--espsecure",
                str(arguments.espsecure_resolved),
            ],
        )

    def test_dry_run_racing_destination_is_not_replaced(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-dry-race-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "plan"
            stage.mkdir(mode=0o700)
            write_private(stage / "plan.json", b"{}")

            def race() -> None:
                final.mkdir(mode=0o700)
                write_private(final / "winner.bin", b"racing-winner")

            with self.assertRaises(ota_release_common.OtaReleaseError):
                factory_dry_run_preparer._publish_validated_stage(
                    stage, final, parent, race
                )
            self.assertEqual((final / "winner.bin").read_bytes(), b"racing-winner")
            self.assertTrue(stage.is_dir())

    def test_dry_run_directory_symlink_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-dry-link-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "plan"
            outside = parent / "outside"
            stage.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            (stage / "linked-directory").symlink_to(outside, target_is_directory=True)

            with self.assertRaises(factory_dry_run_preparer.FactoryDryRunError):
                factory_dry_run_preparer._publish_validated_stage(
                    stage, final, parent, lambda: None
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO requires POSIX mkfifo")
    def test_dry_run_special_file_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-dry-special-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "plan"
            stage.mkdir(mode=0o700)
            os.mkfifo(stage / "named-pipe", mode=0o600)

            with self.assertRaises(factory_dry_run_preparer.FactoryDryRunError):
                factory_dry_run_preparer._publish_validated_stage(
                    stage, final, parent, lambda: None
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_dry_run_post_validation_mutation_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-dry-mutation-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "plan"
            stage.mkdir(mode=0o700)
            artifact = stage / "plan.json"
            write_private(artifact, b"before")
            original_status = artifact.stat()
            mutated = False

            def validate_then_mutate() -> None:
                nonlocal mutated
                artifact.write_bytes(b"mutate")
                os.utime(
                    artifact,
                    ns=(original_status.st_atime_ns, original_status.st_mtime_ns),
                )
                mutated = True

            with self.assertRaisesRegex(
                factory_dry_run_preparer.FactoryDryRunError,
                "changed during semantic validation",
            ):
                factory_dry_run_preparer._publish_validated_stage(
                    stage, final, parent, validate_then_mutate
                )
            self.assertTrue(mutated)
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_dry_run_post_validation_insertion_is_not_published(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-dry-insertion-") as root:
            parent = Path(root)
            stage = parent / ".stage"
            final = parent / "plan"
            outside = parent / "outside"
            stage.mkdir(mode=0o700)
            outside.mkdir(mode=0o700)
            write_private(stage / "plan.json", b"before")

            def validate_then_insert() -> None:
                (stage / "inserted").symlink_to(outside, target_is_directory=True)

            with self.assertRaises(factory_dry_run_preparer.FactoryDryRunError):
                factory_dry_run_preparer._publish_validated_stage(
                    stage, final, parent, validate_then_insert
                )
            self.assertFalse(final.exists())
            self.assertTrue(stage.is_dir())

    def test_factory_dry_run_has_transform_only_allowlist_and_complete_map(self) -> None:
        specification = importlib.util.spec_from_file_location(
            "rangelink_factory_dry_run_common", DRY_RUN_COMMON
        )
        self.assertIsNotNone(specification)
        self.assertIsNotNone(specification.loader)
        module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(module)
        self.assertEqual(
            module.ESPSECURE_COMMANDS,
            {
                "decrypt-flash-data",
                "digest-sbv2-public-key",
                "encrypt-flash-data",
                "sign-data",
                "signature-info-v2",
                "verify-signature",
            },
        )
        for forbidden in (
            "erase-flash",
            "write-flash",
            "burn-key",
            "burn-efuse",
        ):
            self.assertNotIn(forbidden, module.ESPSECURE_COMMANDS)
        self.assertEqual(module.ESPEFUSE_READ_COMMAND, "summary")
        self.assertEqual(module.ESPTOOL_READ_COMMAND, "flash-id")
        layout = module.complete_flash_layout()
        self.assertEqual(layout[0]["offset"], 0)
        self.assertEqual(layout[-1]["endExclusive"], 0x1000000)
        self.assertEqual(
            [entry["offset"] for entry in layout if entry["initialAction"] == "write"],
            [0x1000, 0x10000, 0x17000, 0x18000, 0x30000, 0x830000],
        )

        non_pristine = pristine_esp32_efuse_summary()
        non_pristine["ABS_DONE_1"]["value"] = True
        non_pristine["ABS_DONE_1"]["raw_value"] = "0x1"
        with self.assertRaisesRegex(
            module.FactoryDryRunError, "ABS_DONE_1 is already set"
        ):
            module.validate_pristine_esp32_efuses(non_pristine)

        wr_locked = pristine_esp32_efuse_summary()
        wr_locked["WR_DIS"]["value"] = 2
        wr_locked["WR_DIS"]["raw_value"] = "0x2"
        with self.assertRaises(module.FactoryDryRunError):
            module.validate_pristine_esp32_efuses(wr_locked)

        for confused_value in (False, 0.0):
            type_confused = pristine_esp32_efuse_summary()
            type_confused["WR_DIS"]["value"] = confused_value
            with self.assertRaisesRegex(
                module.FactoryDryRunError, "forbidden JSON numeric type"
            ):
                module.validate_pristine_esp32_efuses(type_confused)

        vendor_hardened = pristine_esp32_efuse_summary()
        vendor_hardened["CONSOLE_DEBUG_DISABLE"]["value"] = True
        vendor_hardened["CONSOLE_DEBUG_DISABLE"]["raw_value"] = "0x1"
        normalized = module.validate_pristine_esp32_efuses(vendor_hardened)
        type_confused_normalized = json.loads(json.dumps(normalized))
        type_confused_normalized["fields"]["WR_DIS"]["value"] = False
        snapshot_without_hash = dict(type_confused_normalized)
        snapshot_without_hash.pop("snapshotSha256")
        type_confused_normalized["snapshotSha256"] = module.canonical_json_sha256(
            snapshot_without_hash
        )
        with self.assertRaisesRegex(
            module.FactoryDryRunError, "WR_DIS is not zero/writable"
        ):
            module.validate_normalized_efuse_snapshot(type_confused_normalized)
        changes = module.planned_efuse_changes(
            normalized, "11" * 32, "22" * 32, 3
        )
        console_change = next(
            change
            for change in changes
            if change["field"] == "CONSOLE_DEBUG_DISABLE"
        )
        self.assertEqual(console_change["operation"], "already-satisfied")
        self.assertFalse(console_change["changeRequired"])
        uart_change = next(
            change for change in changes if change["field"] == "UART_DOWNLOAD_DIS"
        )
        self.assertEqual(uart_change["order"], 90)
        self.assertNotIn("gate=12", uart_change["condition"])
        self.assertEqual(uart_change["operation"], "burn-final-atomic-batch")
        final_wr_dis = next(
            change for change in changes if change["field"] == "WR_DIS.bit2"
        )
        self.assertEqual(
            uart_change["atomicBatchId"], final_wr_dis["atomicBatchId"]
        )
        self.assertEqual(final_wr_dis["requiredFinalMask"], 0xF58D)
        prefinal_wr_dis = next(
            change for change in changes if change["field"] == "WR_DIS"
        )
        self.assertEqual(prefinal_wr_dis["planned"]["requiredMask"], 0xF589)
        self.assertEqual(prefinal_wr_dis["planned"]["forbiddenMask"], 1 << 9)
        policy = module.factory_lifecycle_policy()
        self.assertEqual(
            policy["factoryAcceptance"],
            {
                "allSecurityExceptFinalUartLockRequired": True,
                "productionAuthOrCredentialsAllowed": False,
                "state": "uart-open-unshippable-second-stage",
                "uartDownloadDisabled": False,
            },
        )
        self.assertFalse(policy["signedReadbackAloneAuthorizesShipment"])
        self.assertTrue(policy["deviceProductionReadyRequiresPostLockRuntimeAcceptance"])
        self.assertEqual(
            policy["requiredSequence"], module.factory_required_execution_order()
        )
        self.assertEqual(
            policy["requiredSequence"],
            [
                "rom-read-only-identity-preflight-reset-held",
                "approved-release-build-and-signatures-bound",
                "approved-security-and-anti-rollback-floor-preburn",
                "signed-prelock-efuse-key-floor-readback",
                "address-bound-encrypted-flash-write-readback",
                "uart-open-unshippable-second-stage-acceptance",
                "uart-download-disable-last",
                "final-all-efuse-readback",
                "board-signed-post-lock-runtime-acceptance",
                "signed-device-production-readback",
                "release-or-quarantine",
            ],
        )
        floor_change = next(
            change for change in changes if change["field"] == "SECURE_VERSION"
        )
        self.assertEqual(
            floor_change["planned"], {"rawValue": 0x7, "effectiveVersion": 3}
        )
        self.assertIn("before any second-stage boot", floor_change["condition"])
        with self.assertRaises(module.FactoryDryRunError):
            module.planned_efuse_changes(normalized, "11" * 32, "22" * 32, 33)

    def test_security2_verifier_matches_espressif_srp6a_reference(self) -> None:
        specification = importlib.util.spec_from_file_location(
            "rangelink_prepare_factory_bundle", PREPARER
        )
        self.assertIsNotNone(specification)
        self.assertIsNotNone(specification.loader)
        module = importlib.util.module_from_spec(specification)
        specification.loader.exec_module(module)
        verifier = module.srp_security2_verifier(
            "rangelink",
            "security2-test-password",
            bytes.fromhex("00112233445566778899aabbccddeeff"),
        )
        self.assertEqual(len(verifier), 384)
        # Generated independently with ESP-IDF's tools/esp_prov/security/srp6a.py
        # using SHA-512 and its RFC 5054 3072-bit group.
        self.assertEqual(
            hashlib.sha256(verifier).hexdigest(),
            "0232a0a065eabc191d3b81bc1bdc932c60a7dde802183be13029b963f63b7028",
        )

    def test_prepares_and_readback_validates_encrypted_board_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rangelink-factory-test-") as root_text:
            root = Path(root_text)
            inputs = root / "inputs"
            output = root / "output"
            inputs.mkdir(mode=0o700)
            output.mkdir(mode=0o700)

            ca_key = ec.generate_private_key(ec.SECP256R1())
            subject = x509.Name(
                [
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RangeLink Test"),
                    x509.NameAttribute(
                        NameOID.COMMON_NAME, "RangeLink Factory Test Root"
                    ),
                ]
            )
            now = datetime.now(UTC)
            ca_certificate = (
                x509.CertificateBuilder()
                .subject_name(subject)
                .issuer_name(subject)
                .public_key(ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=30))
                .add_extension(
                    x509.BasicConstraints(ca=True, path_length=0), critical=True
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=None,
                        decipher_only=None,
                    ),
                    critical=True,
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                    critical=False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        ca_key.public_key()
                    ),
                    critical=False,
                )
                .sign(ca_key, hashes.SHA256())
            )
            ca_password = b"test-only-ca-password"
            ca_key_path = inputs / "product-ca.key.pem"
            ca_cert_path = inputs / "product-ca.pem"
            ca_password_path = inputs / "ca-password.txt"
            write_private(
                ca_key_path,
                ca_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.BestAvailableEncryption(ca_password),
                ),
            )
            ca_cert_path.write_bytes(
                ca_certificate.public_bytes(serialization.Encoding.PEM)
            )
            ca_cert_path.chmod(0o644)
            write_private(ca_password_path, ca_password + b"\n")

            ota_key = ec.generate_private_key(ec.SECP256R1())
            ota_public_path = inputs / "ota-public.pem"
            ota_public_path.write_bytes(
                ota_key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            ota_public_path.chmod(0o644)
            wifi_password_path = inputs / "wifi-password.txt"
            write_private(wifi_password_path, b"test-wifi-password\n")

            trust_anchor = product_trust_anchor_from_der(
                ca_certificate.public_bytes(serialization.Encoding.DER)
            )
            factory_identity_authority = factory_identity_authority_from_public_key(
                ec.generate_private_key(ec.SECP256R1()).public_key()
            )
            release_contract = descriptor(software_version=1, secure_version=1)
            unsigned_app = esp_image(
                secure_version=1,
                contract=release_contract,
                trust_anchor_descriptor=trust_anchor.descriptor(),
            )
            secure_boot_key = rsa.generate_private_key(
                public_exponent=65537, key_size=3072
            )
            signed_app = signed_sbv2_blob(unsigned_app, secure_boot_key)
            signed_app_path = inputs / "approved-compatibility.sbv2.bin"
            write_private(signed_app_path, signed_app)
            secure_boot_public_path = inputs / "secure-boot-public.pem"
            write_private(
                secure_boot_public_path,
                secure_boot_key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                ),
            )
            release_spec = {
                "schema": 2,
                "environment": "rangelink_production",
                "productIdHex": "524c320045535033325752564457334b",
                "imageRole": 1,
                "readerAbi": 5,
                "writerSchema": 4,
                "readableSchemaMask": 0x18,
                "journalAbi": 1,
                "authorityAbi": 1,
                "featureMask": 0,
                "softwareVersion": 1,
                "factoryIdentityAuthority": factory_identity_authority.record(),
                "productTrustAnchor": trust_anchor.record(),
                "sourceSecureVersion": 1,
                "secureVersion": 1,
                "targetPartition": "ota_0",
            }
            release_spec_path = inputs / "release-spec.json"
            write_private(release_spec_path, canonical_json(release_spec))
            trust_header = generated_product_trust_anchor_header(
                trust_anchor, factory_identity_authority
            )
            generated_sdkconfig = (
                b"CONFIG_BOOTLOADER_APP_SECURE_VERSION=1\n"
                b"CONFIG_APP_SECURE_VERSION=1\n"
                b"CONFIG_SECURE_BOOT=y\n"
                b"CONFIG_SECURE_BOOT_V2_ENABLED=y\n"
                b"CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y\n"
                b"CONFIG_SECURE_FLASH_ENC_ENABLED=y\n"
                b"CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y\n"
                b"CONFIG_NVS_ENCRYPTION=y\n"
                b"CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y\n"
            )
            evidence_value = build_evidence(
                release_spec, unsigned_app, release_contract, trusted=True
            )
            evidence_value["productTrustAnchor"] = {
                **trust_anchor.record(),
                "descriptorSha256": hashlib.sha256(
                    trust_anchor.descriptor()
                ).hexdigest(),
                "descriptorSize": len(trust_anchor.descriptor()),
            }
            evidence_value["generatedInputs"][
                "productTrustAnchorHeaderSha256"
            ] = hashlib.sha256(trust_header).hexdigest()
            evidence_value["generatedInputs"]["sdkconfigSha256"] = hashlib.sha256(
                generated_sdkconfig
            ).hexdigest()
            evidence_path = inputs / "production-build-contract.json"
            write_private(evidence_path, canonical_json(evidence_value))
            builder_key = ec.generate_private_key(ec.SECP256R1())
            builder_public_path = inputs / "trusted-builder-public.pem"
            builder_public_path.write_bytes(
                builder_key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            builder_attestation_path = inputs / "trusted-builder-attestation.json"
            write_private(
                builder_attestation_path,
                sign_trusted_builder_attestation(
                    evidence_path.read_bytes(),
                    builder_key,
                    builder_key.public_key(),
                ),
            )
            builder_policy_path = inputs / "trusted-builder-authority-policy.json"
            write_private(
                builder_policy_path,
                sign_trusted_builder_authority_policy(
                    builder_key.public_key(),
                    str(evidence_value["toolchain"]["builderImageDigest"]),
                    ota_key,
                    ota_key.public_key(),
                ),
            )
            espsecure = ota_release_common.locate_tool("espsecure")
            parsed_spec, spec_digest = ota_release_common.parse_release_spec(
                release_spec_path
            )
            parsed_evidence = ota_release_common.load_build_evidence(
                evidence_path,
                parsed_spec,
                spec_digest,
                trusted_builder_attestation_path=builder_attestation_path,
                trusted_builder_authority_public_key_path=builder_public_path,
                trusted_builder_authority_policy_path=builder_policy_path,
                trusted_builder_policy_authority_public_key_path=ota_public_path,
            )
            signed_info = ota_release_common.inspect_signed_image(
                signed_app_path,
                parsed_spec,
                secure_boot_key.public_key(),
                espsecure,
            )
            manifest_tbs = ota_release_common.encode_manifest_tbs(
                parsed_spec, signed_info
            )
            attestation_tbs = ota_release_common._release_attestation_tbs(
                build_evidence_sha256=parsed_evidence.sha256,
                trusted_builder_attestation_sha256=(
                    parsed_evidence.trusted_builder_attestation.sha256
                ),
                trusted_builder_authority_public_key_spki_sha256=(
                    parsed_evidence.trusted_builder_attestation
                    .authority_public_key_spki_sha256
                ),
                trusted_builder_authority_policy_sha256=(
                    parsed_evidence.trusted_builder_authority_policy.sha256
                ),
                image_sha256=signed_info.sha256,
                manifest_tbs_sha256=hashlib.sha256(manifest_tbs).hexdigest(),
                release_spec_sha256=spec_digest,
            )
            manifest_signature_path = inputs / "manifest.sig"
            attestation_signature_path = inputs / "attestation.sig"
            write_private(
                manifest_signature_path,
                sign_manifest_tbs(
                    manifest_tbs, ota_key, ota_key.public_key()
                ),
            )
            write_private(
                attestation_signature_path,
                sign_release_attestation(
                    attestation_tbs, ota_key, ota_key.public_key()
                ),
            )
            approved_release_bundle = create_release_bundle(
                release_spec_path=release_spec_path,
                build_evidence_path=evidence_path,
                output_path=root / "approved-release",
                secure_boot_public_path=secure_boot_public_path,
                ota_public_path=ota_public_path,
                espsecure=espsecure,
                signed_image_path=signed_app_path,
                manifest_signature_path=manifest_signature_path,
                release_attestation_signature_path=attestation_signature_path,
                trusted_builder_attestation_path=builder_attestation_path,
                trusted_builder_authority_public_key_path=builder_public_path,
                trusted_builder_authority_policy_path=builder_policy_path,
            )
            approved_build_output = root / "approved-build"
            approved_build_output.mkdir(mode=0o700)
            build_outputs = {
                "boot_app0.bin": TEST_BUILD_ARTIFACTS["bootApp0"],
                "bootloader.bin": TEST_BUILD_ARTIFACTS["bootloader"],
                "bootloader.elf": TEST_BUILD_ARTIFACTS["bootloaderElf"],
                "bootloader.map": TEST_BUILD_ARTIFACTS["bootloaderMap"],
                "build-context.json": canonical_json(evidence_value["buildContext"]),
                "build.ninja": TEST_BUILD_ARTIFACTS["buildNinja"],
                "compile_commands.json": TEST_BUILD_ARTIFACTS["compileCommands"],
                "firmware.bin": unsigned_app,
                "firmware.elf": TEST_BUILD_ARTIFACTS["elf"],
                "firmware.map": TEST_BUILD_ARTIFACTS["map"],
                "generated-platformio.ini": TEST_PLATFORMIO,
                "generated-product-trust-anchor.h": trust_header,
                "generated-sdkconfig": generated_sdkconfig,
                "partitions.bin": TEST_BUILD_ARTIFACTS["partitions"],
                "production-build-contract.json": canonical_json(evidence_value),
                "resolved-toolchain-manifest.json": TEST_TOOLCHAIN_MANIFEST,
                "source-input-manifest.json": TEST_SOURCE_MANIFEST,
            }
            self.assertEqual(set(build_outputs), BUILD_OUTPUT_FILES)
            for name, value in build_outputs.items():
                write_private(approved_build_output / name, value)
            signed_bootloader_path = inputs / "approved-bootloader.sbv2.bin"
            write_private(
                signed_bootloader_path,
                signed_sbv2_blob(
                    TEST_BUILD_ARTIFACTS["bootloader"], secure_boot_key
                ),
            )

            command = [
                sys.executable,
                str(PREPARER),
                "--product-ca-cert",
                str(ca_cert_path),
                "--product-ca-key",
                str(ca_key_path),
                "--approved-release-bundle",
                str(approved_release_bundle),
                "--approved-build-output",
                str(approved_build_output),
                "--approved-signed-bootloader",
                str(signed_bootloader_path),
                "--secure-boot-public-key",
                str(secure_boot_public_path),
                "--espsecure",
                str(espsecure),
                "--ca-key-password-file",
                str(ca_password_path),
                "--ota-public-key",
                str(ota_public_path),
                "--trusted-builder-authority-public-key",
                str(builder_public_path),
                "--wifi-ssid",
                "RangeLink-Factory-Test",
                "--wifi-password-file",
                str(wifi_password_path),
                "--output-root",
                str(output),
            ]
            completed = subprocess.run(
                command,
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(
                completed.returncode,
                0,
                msg=f"stdout:\n{completed.stdout}\nstderr:\n{completed.stderr}",
            )
            wrong_ota_key = ec.generate_private_key(ec.SECP256R1())
            wrong_ota_path = inputs / "wrong-ota-public.pem"
            wrong_ota_path.write_bytes(
                wrong_ota_key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            wrong_ota_path.chmod(0o600)
            wrong_command = list(command)
            wrong_command[wrong_command.index(str(ota_public_path))] = str(
                wrong_ota_path
            )
            wrong_ota_result = subprocess.run(
                wrong_command,
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(wrong_ota_result.returncode, 0)
            self.assertIn(
                "approved factory release/build/signatures are invalid",
                wrong_ota_result.stderr,
            )

            bundles = [entry for entry in output.iterdir() if entry.is_dir()]
            self.assertEqual(len(bundles), 1)
            bundle = bundles[0]
            self.assertRegex(bundle.name, r"^[A-Za-z0-9_-]{22}$")
            self.assertFalse(
                any(path.name.startswith(".stage-") for path in output.iterdir())
            )

            validation_command = [
                sys.executable,
                str(VALIDATOR),
                str(bundle),
                "--approved-release-bundle",
                str(approved_release_bundle),
                "--approved-build-output",
                str(approved_build_output),
                "--approved-signed-bootloader",
                str(signed_bootloader_path),
                "--secure-boot-public-key",
                str(secure_boot_public_path),
                "--ota-public-key",
                str(ota_public_path),
                "--trusted-builder-authority-public-key",
                str(builder_public_path),
                "--espsecure",
                str(espsecure),
            ]

            validation = subprocess.run(
                validation_command,
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(
                validation.returncode,
                0,
                msg=f"stdout:\n{validation.stdout}\nstderr:\n{validation.stderr}",
            )
            self.assertIn("hardware unchanged", validation.stdout)
            unbound_validation = subprocess.run(
                [sys.executable, str(VALIDATOR), str(bundle)],
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(unbound_validation.returncode, 0)
            self.assertIn("--approved-release-bundle", unbound_validation.stderr)
            wrong_validation_command = list(validation_command)
            wrong_validation_command[
                wrong_validation_command.index(str(ota_public_path))
            ] = str(wrong_ota_path)
            wrong_validation = subprocess.run(
                wrong_validation_command,
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(wrong_validation.returncode, 0)
            self.assertIn("policy signer", wrong_validation.stderr)
            manifest_path = bundle / "factory-bundle.json"
            original_manifest = manifest_path.read_bytes()
            for field, replacement in (
                ("schema", 1.0),
                ("minimumSecureVersion", True),
            ):
                confused_manifest = json.loads(original_manifest)
                confused_manifest[field] = replacement
                manifest_path.write_text(
                    json.dumps(confused_manifest, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
                confused_validation = subprocess.run(
                    validation_command,
                    cwd=REPOSITORY,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertNotEqual(confused_validation.returncode, 0)
            artifact_confused = json.loads(original_manifest)
            first_artifact = next(iter(artifact_confused["artifacts"].values()))
            first_artifact["size"] = float(first_artifact["size"])
            manifest_path.write_text(
                json.dumps(artifact_confused, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
            artifact_validation = subprocess.run(
                validation_command,
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertNotEqual(artifact_validation.returncode, 0)
            manifest_path.write_bytes(original_manifest)
            if approved_build_output.is_dir():
                preflight = subprocess.run(
                    [
                        sys.executable,
                        str(PREFLIGHT),
                        str(bundle),
                        "--approved-build-output",
                        str(approved_build_output),
                    ],
                    cwd=REPOSITORY,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(
                    preflight.returncode,
                    0,
                    msg=f"stdout:\n{preflight.stdout}\nstderr:\n{preflight.stderr}",
                )
                self.assertIn("Factory input preflight: PASS", preflight.stdout)
                self.assertIn("0x018000", preflight.stdout)
                self.assertIn("Hardware unchanged", preflight.stdout)

                external_factory_inputs = {
                    name: os.environ.get(name)
                    for name in (
                        "RANGELINK_TEST_APPROVED_RELEASE_BUNDLE",
                        "RANGELINK_TEST_APPROVED_BUILD_OUTPUT",
                        "RANGELINK_TEST_APPROVED_SIGNED_BOOTLOADER",
                        "RANGELINK_TEST_SECURE_BOOT_PUBLIC_KEY",
                        "RANGELINK_TEST_OTA_PUBLIC_KEY",
                        "RANGELINK_TEST_TRUSTED_BUILDER_PUBLIC_KEY",
                    )
                }
                if ESPSECURE.is_file() and all(external_factory_inputs.values()):
                    dry_run_root = root / "dry-runs"
                    dry_run_root.mkdir(mode=0o700)
                    flash_key_path = inputs / "flash-encryption.key.bin"
                    efuse_summary_path = inputs / "efuse-summary.json"
                    write_private(flash_key_path, bytes(range(32)))
                    efuse_summary_path.write_text(
                        json.dumps(pristine_esp32_efuse_summary()),
                        encoding="utf-8",
                    )
                    efuse_summary_path.chmod(0o600)
                    dry_run = subprocess.run(
                        [
                            sys.executable,
                            str(DRY_RUN_PREPARER),
                            str(bundle),
                            "--approved-release-bundle",
                            external_factory_inputs[
                                "RANGELINK_TEST_APPROVED_RELEASE_BUNDLE"
                            ],
                            "--approved-build-output",
                            external_factory_inputs[
                                "RANGELINK_TEST_APPROVED_BUILD_OUTPUT"
                            ],
                            "--approved-signed-bootloader",
                            external_factory_inputs[
                                "RANGELINK_TEST_APPROVED_SIGNED_BOOTLOADER"
                            ],
                            "--secure-boot-public-key",
                            external_factory_inputs[
                                "RANGELINK_TEST_SECURE_BOOT_PUBLIC_KEY"
                            ],
                            "--ota-public-key",
                            external_factory_inputs["RANGELINK_TEST_OTA_PUBLIC_KEY"],
                            "--trusted-builder-authority-public-key",
                            external_factory_inputs[
                                "RANGELINK_TEST_TRUSTED_BUILDER_PUBLIC_KEY"
                            ],
                            "--flash-encryption-key",
                            str(flash_key_path),
                            "--efuse-summary-file",
                            str(efuse_summary_path),
                            "--flash-size-mib",
                            "16",
                            "--output-root",
                            str(dry_run_root),
                            "--espsecure",
                            str(ESPSECURE),
                        ],
                        cwd=REPOSITORY,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        dry_run.returncode,
                        0,
                        msg=f"stdout:\n{dry_run.stdout}\nstderr:\n{dry_run.stderr}",
                    )
                    self.assertIn("Factory dry-run preparation: PASS", dry_run.stdout)
                    self.assertIn("Hardware unchanged", dry_run.stdout)
                    dry_runs = list((dry_run_root / bundle.name).iterdir())
                    self.assertEqual(len(dry_runs), 1)
                    prepared = dry_runs[0]
                    plan = json.loads(
                        (prepared / "factory-dry-run.json").read_text(
                            encoding="utf-8"
                        )
                    )
                    self.assertEqual(plan["schema"], 2)
                    self.assertFalse(plan["hardwareMutationPerformed"])
                    self.assertFalse(plan["eraseWriteBurnCommandsGenerated"])
                    self.assertEqual(
                        plan["requiredExecutionOrder"],
                        plan["factoryLifecycle"]["requiredSequence"],
                    )
                    self.assertEqual(
                        plan["factoryLifecycle"]["postLockFailureAction"],
                        "quarantine",
                    )
                    self.assertFalse(
                        plan["factoryLifecycle"][
                            "signedReadbackAloneAuthorizesShipment"
                        ]
                    )
                    self.assertEqual(
                        {image["offset"] for image in plan["flashImages"]},
                        {0x1000, 0x10000, 0x17000, 0x18000, 0x30000, 0x830000},
                    )
                    self.assertEqual(plan["flashLayout"][0]["offset"], 0)
                    self.assertEqual(plan["flashLayout"][-1]["endExclusive"], 0x1000000)
                    self.assertIn(
                        "UART_DOWNLOAD_DIS",
                        {change["field"] for change in plan["plannedEfuseChanges"]},
                    )
                    self.assertNotIn(
                        b"PRIVATE KEY-----",
                        b"".join(
                            path.read_bytes()
                            for path in prepared.rglob("*")
                            if path.is_file() and path.stat().st_size < 2 * 1024 * 1024
                        ),
                    )
                    validation_binding_args = [
                        "--factory-bundle",
                        str(bundle),
                        "--approved-release-bundle",
                        external_factory_inputs[
                            "RANGELINK_TEST_APPROVED_RELEASE_BUNDLE"
                        ],
                        "--approved-build-output",
                        external_factory_inputs[
                            "RANGELINK_TEST_APPROVED_BUILD_OUTPUT"
                        ],
                        "--approved-signed-bootloader",
                        external_factory_inputs[
                            "RANGELINK_TEST_APPROVED_SIGNED_BOOTLOADER"
                        ],
                        "--ota-public-key",
                        external_factory_inputs["RANGELINK_TEST_OTA_PUBLIC_KEY"],
                        "--trusted-builder-authority-public-key",
                        external_factory_inputs[
                            "RANGELINK_TEST_TRUSTED_BUILDER_PUBLIC_KEY"
                        ],
                    ]
                    dry_validation = subprocess.run(
                        [
                            sys.executable,
                            str(DRY_RUN_VALIDATOR),
                            str(prepared),
                            "--flash-encryption-key",
                            str(flash_key_path),
                            *validation_binding_args,
                            "--espsecure",
                            str(ESPSECURE),
                        ],
                        cwd=REPOSITORY,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        dry_validation.returncode,
                        0,
                        msg=(
                            f"stdout:\n{dry_validation.stdout}\n"
                            f"stderr:\n{dry_validation.stderr}"
                        ),
                    )
                    self.assertIn("Factory dry-run validation: PASS", dry_validation.stdout)

                    plan_path = prepared / "factory-dry-run.json"
                    original_plan = plan_path.read_bytes()
                    lifecycle_tampered = json.loads(original_plan)
                    lifecycle_tampered["requiredExecutionOrder"][1:3] = reversed(
                        lifecycle_tampered["requiredExecutionOrder"][1:3]
                    )
                    plan_path.write_text(
                        json.dumps(lifecycle_tampered, ensure_ascii=False, indent=2)
                        + "\n",
                        encoding="utf-8",
                    )
                    lifecycle_validation = subprocess.run(
                        [
                            sys.executable,
                            str(DRY_RUN_VALIDATOR),
                            str(prepared),
                            "--flash-encryption-key",
                            str(flash_key_path),
                            *validation_binding_args,
                            "--espsecure",
                            str(ESPSECURE),
                        ],
                        cwd=REPOSITORY,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(lifecycle_validation.returncode, 1)
                    self.assertIn(
                        "factory transition order mismatch",
                        lifecycle_validation.stderr,
                    )
                    plan_path.write_bytes(original_plan)
                    plan_path.chmod(0o600)

                    encrypted_app = prepared / next(
                        image["output"]
                        for image in plan["flashImages"]
                        if image["name"] == "ota_0"
                    )
                    tampered_app = bytearray(encrypted_app.read_bytes())
                    tampered_app[len(tampered_app) // 2] ^= 0x01
                    encrypted_app.write_bytes(tampered_app)
                    encrypted_app.chmod(0o600)
                    tampered_dry_validation = subprocess.run(
                        [
                            sys.executable,
                            str(DRY_RUN_VALIDATOR),
                            str(prepared),
                            "--flash-encryption-key",
                            str(flash_key_path),
                            *validation_binding_args,
                            "--espsecure",
                            str(ESPSECURE),
                        ],
                        cwd=REPOSITORY,
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(tampered_dry_validation.returncode, 1)
                    self.assertIn(
                        "image hash/size mismatch", tampered_dry_validation.stderr
                    )

            manifest = json.loads(
                (bundle / "factory-bundle.json").read_text(encoding="utf-8")
            )
            self.assertEqual(manifest["boardId"], bundle.name)
            self.assertEqual(manifest["status"], "prepared-not-flashed")
            self.assertFalse(manifest["hardwareMutationsPerformed"])
            self.assertEqual(
                (bundle / "private/nvs-keys.bin").stat().st_size, 0x1000
            )
            self.assertEqual(
                (bundle / "private/rangelink-nvs.bin").stat().st_size, 0x40000
            )
            for secret in (bundle / "private").rglob("*"):
                self.assertEqual(
                    stat.S_IMODE(secret.stat().st_mode),
                    0o700 if secret.is_dir() else 0o600,
                )
            self.assertNotIn(
                b"PRIVATE KEY",
                b"".join(
                    path.read_bytes()
                    for path in bundle.rglob("*")
                    if path.is_file() and path.stat().st_size < 1024 * 1024
                ),
            )

            # Co-tamper every retained seed and the encrypted NVS copy, then
            # repair every self-asserted hash.  The validator must still reject
            # because it independently replays the production C++ seed builder
            # from state_a, signed app, board/release/floor inputs.
            manifest_path = bundle / "factory-bundle.json"
            original_manifest_bytes = manifest_path.read_bytes()
            seed_names = {
                "state/life_a": "migration-lifecycle-a.bin",
                "state/life_b": "migration-lifecycle-b.bin",
                "state5/root_a": "migration-authority-root-a.bin",
                "state5/cut_a": "migration-authority-commit-a.bin",
                "state5/cut_b": "migration-authority-commit-b.bin",
            }
            original_seed_values = {
                key: (bundle / f"private/migration-seed/{name}").read_bytes()
                for key, name in seed_names.items()
            }
            original_encrypted_nvs = (
                bundle / "private/rangelink-nvs.bin"
            ).read_bytes()
            with tempfile.TemporaryDirectory(
                prefix="rangelink-co-tampered-seed-"
            ) as tamper_temporary:
                tamper_root = Path(tamper_temporary)
                tamper_root.chmod(0o700)
                decrypted_name = "original-plaintext.bin"
                decrypted_result = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "esp_idf_nvs_partition_gen",
                        "decrypt",
                        str(bundle / "private/rangelink-nvs.bin"),
                        str(bundle / "private/nvs-keys.bin"),
                        decrypted_name,
                        "--outdir",
                        str(tamper_root),
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(decrypted_result.returncode, 0)
                decoded = parse_factory_plaintext_nvs(
                    (tamper_root / decrypted_name).read_bytes()
                )
                mutated_seed_values: dict[str, bytes] = {}
                for key in seed_names:
                    value = bytearray(original_seed_values[key])
                    value[-1] ^= 0x01
                    mutated_seed_values[key] = bytes(value)
                # Preserve required peer equality while corrupting both peers.
                mutated_seed_values["state/life_b"] = mutated_seed_values[
                    "state/life_a"
                ]
                mutated_seed_values["state5/cut_b"] = mutated_seed_values[
                    "state5/cut_a"
                ]
                input_files: dict[str, Path] = {}
                for key, value in {
                    "state/state_a": decoded["state"]["state_a"],
                    "state5/wap_psk": decoded["state5"]["wap_psk"],
                    **mutated_seed_values,
                }.items():
                    path = tamper_root / (key.replace("/", "-") + ".bin")
                    write_private(path, value)
                    input_files[key] = path
                csv_path = tamper_root / "protected-state.csv"
                with csv_path.open("x", encoding="utf-8", newline="") as stream:
                    writer = csv.writer(stream, lineterminator="\n")
                    writer.writerow(["key", "type", "encoding", "value"])
                    writer.writerow(["state", "namespace", "", ""])
                    writer.writerow(
                        ["state_a", "file", "binary", input_files["state/state_a"]]
                    )
                    writer.writerow(
                        ["life_a", "file", "binary", input_files["state/life_a"]]
                    )
                    writer.writerow(
                        ["life_b", "file", "binary", input_files["state/life_b"]]
                    )
                    writer.writerow(["state5", "namespace", "", ""])
                    writer.writerow(
                        ["root_a", "file", "binary", input_files["state5/root_a"]]
                    )
                    writer.writerow(
                        ["cut_a", "file", "binary", input_files["state5/cut_a"]]
                    )
                    writer.writerow(
                        ["cut_b", "file", "binary", input_files["state5/cut_b"]]
                    )
                    writer.writerow(
                        ["wap_psk", "file", "binary", input_files["state5/wap_psk"]]
                    )
                    writer.writerow(["ota", "namespace", "", ""])
                csv_path.chmod(0o600)
                for command in (
                    [
                        "encrypt",
                        str(csv_path),
                        "co-tampered.bin",
                        "0x40000",
                        "--inputkey",
                        str(bundle / "private/nvs-keys.bin"),
                    ],
                    [
                        "generate",
                        str(csv_path),
                        "co-tampered-plaintext.bin",
                        "0x40000",
                    ],
                ):
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-m",
                            "esp_idf_nvs_partition_gen",
                            *command,
                            "--outdir",
                            str(tamper_root),
                        ],
                        text=True,
                        capture_output=True,
                        check=False,
                    )
                    self.assertEqual(
                        result.returncode,
                        0,
                        msg=f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}",
                    )
                for key, name in seed_names.items():
                    relative = f"private/migration-seed/{name}"
                    path = bundle / relative
                    write_private(path, mutated_seed_values[key])
                    digest = hashlib.sha256(mutated_seed_values[key]).hexdigest()
                    manifest["artifacts"][relative]["sha256"] = digest
                    manifest["artifacts"][relative]["size"] = len(
                        mutated_seed_values[key]
                    )
                    manifest["migrationSeed"]["records"][key]["sha256"] = digest
                    manifest["migrationSeed"]["records"][key]["size"] = len(
                        mutated_seed_values[key]
                    )
                co_tampered_nvs = (tamper_root / "co-tampered.bin").read_bytes()
                write_private(bundle / "private/rangelink-nvs.bin", co_tampered_nvs)
                manifest["artifacts"]["private/rangelink-nvs.bin"][
                    "sha256"
                ] = hashlib.sha256(co_tampered_nvs).hexdigest()
                manifest["artifacts"]["private/rangelink-nvs.bin"]["size"] = len(
                    co_tampered_nvs
                )
                manifest["decryptedNvsSha256"] = hashlib.sha256(
                    (tamper_root / "co-tampered-plaintext.bin").read_bytes()
                ).hexdigest()
                manifest_path.write_text(
                    json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8",
                )
                manifest_path.chmod(0o600)
                co_tampered_validation = subprocess.run(
                    validation_command,
                    cwd=REPOSITORY,
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(co_tampered_validation.returncode, 1)
                self.assertIn(
                    "factory seed semantic replay mismatch",
                    co_tampered_validation.stderr,
                )
            manifest_path.write_bytes(original_manifest_bytes)
            manifest_path.chmod(0o600)
            for key, name in seed_names.items():
                write_private(
                    bundle / f"private/migration-seed/{name}",
                    original_seed_values[key],
                )
            write_private(
                bundle / "private/rangelink-nvs.bin", original_encrypted_nvs
            )

            encrypted_nvs_path = bundle / "private/rangelink-nvs.bin"
            tampered_nvs = bytearray(encrypted_nvs_path.read_bytes())
            tampered_nvs[len(tampered_nvs) // 2] ^= 0x01
            encrypted_nvs_path.write_bytes(tampered_nvs)
            encrypted_nvs_path.chmod(0o600)
            tampered_validation = subprocess.run(
                validation_command,
                cwd=REPOSITORY,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(tampered_validation.returncode, 1)
            self.assertIn("artifact hash/size mismatch", tampered_validation.stderr)

    def test_ca_and_leaf_certificate_profiles_are_exact(self) -> None:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "RangeLink profile root")]
        )
        now = datetime.now(UTC)

        def ca_builder() -> x509.CertificateBuilder:
            return (
                x509.CertificateBuilder()
                .subject_name(ca_name)
                .issuer_name(ca_name)
                .public_key(ca_key.public_key())
                .serial_number(1)
                .not_valid_before(now - timedelta(days=1))
                .not_valid_after(now + timedelta(days=30))
                .add_extension(
                    x509.BasicConstraints(ca=True, path_length=0), critical=True
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=True,
                        crl_sign=True,
                        encipher_only=None,
                        decipher_only=None,
                    ),
                    critical=True,
                )
            )

        incomplete_ca = ca_builder().sign(ca_key, hashes.SHA256())
        with self.assertRaises(ProductTrustAnchorError):
            product_trust_anchor_from_der(
                incomplete_ca.public_bytes(serialization.Encoding.DER)
            )
        ca = (
            ca_builder()
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    ca_key.public_key()
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        product_trust_anchor_from_der(ca.public_bytes(serialization.Encoding.DER))

        board_id = "A" * 22
        uri = f"urn:uwb-board:{board_id}"
        leaf_key = ec.generate_private_key(ec.SECP256R1())

        def leaf_builder(*, wrong_subject: bool = False) -> x509.CertificateBuilder:
            subject_board = "B" * 22 if wrong_subject else board_id
            return (
                x509.CertificateBuilder()
                .subject_name(
                    x509.Name(
                        [
                            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "RangeLink"),
                            x509.NameAttribute(
                                NameOID.ORGANIZATIONAL_UNIT_NAME,
                                "PREPRODUCTION Device",
                            ),
                            x509.NameAttribute(NameOID.COMMON_NAME, subject_board),
                        ]
                    )
                )
                .issuer_name(ca.subject)
                .public_key(leaf_key.public_key())
                .serial_number(2)
                .not_valid_before(now - timedelta(minutes=5))
                .not_valid_after(now + timedelta(days=1))
                .add_extension(
                    x509.BasicConstraints(ca=False, path_length=None), critical=True
                )
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True,
                        content_commitment=False,
                        key_encipherment=False,
                        data_encipherment=False,
                        key_agreement=False,
                        key_cert_sign=False,
                        crl_sign=False,
                        encipher_only=None,
                        decipher_only=None,
                    ),
                    critical=True,
                )
                .add_extension(
                    x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                    critical=False,
                )
                .add_extension(
                    x509.SubjectAlternativeName(
                        [x509.UniformResourceIdentifier(uri)]
                    ),
                    critical=False,
                )
                .add_extension(
                    x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()),
                    critical=False,
                )
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        ca_key.public_key()
                    ),
                    critical=False,
                )
            )

        valid_leaf = leaf_builder().sign(ca_key, hashes.SHA256())
        validate_board_tls_profile(valid_leaf, ca, uri)
        wrong_subject = leaf_builder(wrong_subject=True).sign(ca_key, hashes.SHA256())
        with self.assertRaises(BundleValidationError):
            validate_board_tls_profile(wrong_subject, ca, uri)
        extra_extension = (
            leaf_builder()
            .add_extension(
                x509.UnrecognizedExtension(
                    ObjectIdentifier("1.3.6.1.4.1.55555.1"), b"test"
                ),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        with self.assertRaises(BundleValidationError):
            validate_board_tls_profile(extra_extension, ca, uri)

    def test_refuses_factory_output_inside_repository(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                str(PREPARER),
                "--product-ca-cert",
                str(REPOSITORY / "missing-ca.pem"),
                "--product-ca-key",
                str(REPOSITORY / "missing-ca-key.pem"),
                "--approved-release-bundle",
                str(REPOSITORY / "missing-release-bundle"),
                "--approved-build-output",
                str(REPOSITORY / "missing-build-output"),
                "--approved-signed-bootloader",
                str(REPOSITORY / "missing-signed-bootloader.bin"),
                "--secure-boot-public-key",
                str(REPOSITORY / "missing-secure-boot-public.pem"),
                "--ota-public-key",
                str(REPOSITORY / "missing-ota.pem"),
                "--trusted-builder-authority-public-key",
                str(REPOSITORY / "missing-builder.pem"),
                "--wifi-ssid",
                "unused",
                "--wifi-open",
                "--output-root",
                str(REPOSITORY / "factory-output-must-be-rejected"),
            ],
            cwd=REPOSITORY,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 1)
        self.assertIn("outside the Git repository", completed.stderr)
        self.assertFalse((REPOSITORY / "factory-output-must-be-rejected").exists())

    def test_legacy_self_asserted_release_binding_cli_is_rejected(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                str(PREPARER),
                "--product-ca-cert",
                "unused",
                "--product-ca-key",
                "unused",
                "--approved-release-bundle",
                "unused",
                "--approved-build-output",
                "unused",
                "--approved-signed-bootloader",
                "unused",
                "--secure-boot-public-key",
                "unused",
                "--ota-public-key",
                "unused",
                "--trusted-builder-authority-public-key",
                "unused",
                "--approved-release-binding",
                "legacy.json",
                "--signed-compatibility-app",
                "legacy.bin",
                "--wifi-ssid",
                "unused",
                "--wifi-open",
                "--output-root",
                "unused",
            ],
            cwd=REPOSITORY,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 2)
        self.assertIn("self-asserted", completed.stderr)


if __name__ == "__main__":
    unittest.main()
