from __future__ import annotations

import copy
import base64
import hashlib
import json
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


SCRIPT_DIR = Path(__file__).resolve().parents[1]
TEST_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

from factory_dry_run_common import (  # noqa: E402
    FACTORY_WR_DIS_PREFINAL_MASK,
    complete_flash_layout,
    factory_required_execution_order,
    planned_efuse_changes,
    validate_pristine_esp32_efuses,
)
from factory_release_binding import factory_release_binding_sha256  # noqa: E402
from ota_release_common import P256_ORDER, canonical_json, factory_policy_record  # noqa: E402
from trust_anchor_fixture import (  # noqa: E402
    TEST_FACTORY_IDENTITY_AUTHORITY,
    TEST_PRODUCT_TRUST_ANCHOR,
)
from verify_device_production_readback import (  # noqa: E402
    DeviceReadbackError,
    READBACK_SCHEMA,
    READBACK_SIGNATURE_DOMAIN,
    READBACK_STAGE,
    RUNTIME_RECEIPT_DOMAIN,
    _chip_identity_sha256,
    _verify_device_production_readback_semantics as verify_device_production_readback,
    verify_device_production_readback as verify_authorized_device_production_readback,
)


def pristine_efuse_summary() -> dict[str, object]:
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


class DeviceProductionReadbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="rangelink-readback-")
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.board_private = ec.generate_private_key(ec.SECP256R1())
        self.public_path = self.root / "factory-authority-public.pem"
        self.board_public_path = self.root / "board-identity-public.bin"
        self.public_path.write_bytes(
            self.private.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.board_public_path.write_bytes(
            self.board_private.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            )
        )
        os.chmod(self.public_path, 0o600)
        os.chmod(self.board_public_path, 0o600)
        der = self.private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        board_der = self.board_private.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.spec = {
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
            "softwareVersion": 9,
            "factoryIdentityAuthority": TEST_FACTORY_IDENTITY_AUTHORITY.record(),
            "productTrustAnchor": TEST_PRODUCT_TRUST_ANCHOR.record(),
            "sourceSecureVersion": 3,
            "secureVersion": 3,
            "targetPartition": "ota_0",
        }
        release_spec_sha256 = hashlib.sha256(canonical_json(self.spec)).hexdigest()
        self.signed_image_source = b"signed application source"
        self.signed_bootloader_source = b"signed bootloader source"
        self.signed_image_sha256 = hashlib.sha256(
            self.signed_image_source
        ).hexdigest()
        self.signed_bootloader_sha256 = hashlib.sha256(
            self.signed_bootloader_source
        ).hexdigest()
        self.unsigned_image_sha256 = "11" * 32
        self.secure_boot_digest = "12" * 32
        self.release_path = self.root / "release.json"
        self.release_path.write_bytes(
            canonical_json(
                {
                    "buildEvidence": {
                        "file": "production-build-contract.json",
                        "sha256": "31" * 32,
                    },
                    "buildContract": {
                        key: self.spec[key]
                        for key in (
                            "authorityAbi",
                            "environment",
                            "featureMask",
                            "imageRole",
                            "journalAbi",
                            "productIdHex",
                            "readableSchemaMask",
                            "readerAbi",
                            "secureVersion",
                            "softwareVersion",
                            "writerSchema",
                        )
                    },
                    "factoryIdentityAuthority": (
                        TEST_FACTORY_IDENTITY_AUTHORITY.record()
                    ),
                    "factoryLifecycle": factory_policy_record(),
                    "image": {
                        "secureBootEfuseKeyDigestSha256": self.secure_boot_digest,
                        "sha256": self.signed_image_sha256,
                        "unsignedLogicalSha256": self.unsigned_image_sha256,
                    },
                    "productTrustAnchor": {
                        **TEST_PRODUCT_TRUST_ANCHOR.record(),
                        "descriptorSha256": hashlib.sha256(
                            TEST_PRODUCT_TRUST_ANCHOR.descriptor()
                        ).hexdigest(),
                        "descriptorSize": len(TEST_PRODUCT_TRUST_ANCHOR.descriptor()),
                    },
                    "releaseClass": "production",
                    "releasePolicy": {
                        "efuseFloorMutationAuthorized": False,
                        "runtimeConfirmationMayMutateEfuseFloor": True,
                        "secureVersionRelation": "equal",
                        "sourceSecureVersion": 3,
                    },
                    "releaseSpecSha256": release_spec_sha256,
                    "targetPartition": {
                        "address": 0x30000,
                        "name": "ota_0",
                        "size": 0x400000,
                        "slot": 0,
                    },
                }
            )
        )
        os.chmod(self.release_path, 0o600)
        mac_hex = "7cdfa1234567"
        board_id = "01" * 16
        board_id_label = base64.urlsafe_b64encode(bytes.fromhex(board_id)).decode(
            "ascii"
        ).rstrip("=")
        ceremony_id = "20" * 32
        efuses = {
            "ABS_DONE_0": False,
            "ABS_DONE_1": True,
            "BLOCK1": {"readable": False, "value": "redacted", "writeable": False},
            "BLOCK2": {
                "readable": True,
                "valueHex": self.secure_boot_digest,
                "writeable": False,
            },
            "CODING_SCHEME": {"readable": True, "value": 0},
            "CONSOLE_DEBUG_DISABLE": True,
            "DISABLE_DL_CACHE": True,
            "DISABLE_DL_DECRYPT": True,
            "DISABLE_DL_ENCRYPT": True,
            "DIS_CACHE": False,
            "FLASH_CRYPT_CONFIG": 0xF,
            "FLASH_CRYPT_CNT": 0x7F,
            "JTAG_DISABLE": True,
            "MAC": {"readable": True, "valueHex": mac_hex},
            "RD_DIS": {"readable": True, "value": 1, "writeable": False},
            "SECURE_VERSION": {
                "effectiveVersion": 3,
                "rawValue": 0x7,
                "readable": True,
                "writeable": True,
            },
            "UART_DOWNLOAD_DIS": True,
            "WAFER_VERSION_MAJOR": {"readable": True, "value": 3},
            "WR_DIS": {"readable": True, "value": 0xF58D},
        }
        self.factory_bundle = self.root / board_id_label
        (self.factory_bundle / "public").mkdir(parents=True, mode=0o700)
        (self.factory_bundle / "private").mkdir(mode=0o700)
        os.chmod(self.factory_bundle, 0o700)
        factory_board_public = self.board_public_path.read_bytes()
        factory_nvs_keys = bytes(range(256)) * 16
        factory_protected_nvs = b"protected-nvs-ciphertext".ljust(0x40000, b"\x5a")
        factory_files = {
            "public/board-identity-public.bin": factory_board_public,
            "private/nvs-keys.bin": factory_nvs_keys,
            "private/rangelink-nvs.bin": factory_protected_nvs,
        }
        for relative, value in factory_files.items():
            path = self.factory_bundle / relative
            path.write_bytes(value)
            os.chmod(path, 0o600)
        approved_release = {
            "buildEvidenceSha256": "31" * 32,
            "bootApp0Sha256": hashlib.sha256(
                b"boot app0 source".ljust(0x2000, b"\xff")
            ).hexdigest(),
            "bootApp0Size": 0x2000,
            "factoryIdentityAuthority": TEST_FACTORY_IDENTITY_AUTHORITY.record(),
            "manifestSha256": "45" * 32,
            "otaPublicKeySec1Sha256": "48" * 32,
            "otaPublicKeySpkiSha256": "49" * 32,
            "partitionsSha256": hashlib.sha256(b"partition source").hexdigest(),
            "partitionsSize": len(b"partition source"),
            "productTrustAnchor": TEST_PRODUCT_TRUST_ANCHOR.record(),
            "releaseAttestationSignatureSha256": "46" * 32,
            "releaseJsonSha256": hashlib.sha256(
                self.release_path.read_bytes()
            ).hexdigest(),
            "releaseSpecSha256": release_spec_sha256,
            "schema": 2,
            "secureBootEfuseKeyDigestHex": self.secure_boot_digest,
            "secureVersion": 3,
            "signedBootloaderSha256": self.signed_bootloader_sha256,
            "signedBootloaderSize": len(self.signed_bootloader_source),
            "signedImageSha256": self.signed_image_sha256,
            "signedImageSize": len(self.signed_image_source),
            "softwareVersion": 9,
            "targetPartition": "ota_0",
            "targetPartitionAddress": 0x30000,
            "unsignedLogicalImageSha256": self.unsigned_image_sha256,
            "unsignedLogicalImageSize": 4096,
            "unsignedBootloaderSha256": "4a" * 32,
            "unsignedBootloaderElfSha256": "4b" * 32,
            "unsignedBootloaderMapSha256": "4c" * 32,
            "unsignedBootloaderSize": 2048,
        }
        self.cryptographically_approved_release = SimpleNamespace(
            record=json.loads(self.release_path.read_bytes()),
            binding=copy.deepcopy(approved_release),
        )
        factory_manifest = {
            "approvedRelease": approved_release,
            "artifacts": {
                relative: {
                    "sensitivity": (
                        "secret" if relative.startswith("private/") else "public"
                    ),
                    "sha256": hashlib.sha256(value).hexdigest(),
                    "size": len(value),
                }
                for relative, value in factory_files.items()
            },
            "boardEpoch": "1",
            "boardId": board_id_label,
            "boardIdentityFingerprintSha256": hashlib.sha256(
                factory_board_public
            ).hexdigest(),
            "boardTlsCertificateSha256": "41" * 32,
            "createdAt": "2026-08-26T23:00:00+00:00",
            "decryptedNvsSha256": "42" * 32,
            "flashLayout": {
                "nvsKeys": {
                    "offset": 0x17000,
                    "requiresFlashEncryption": True,
                    "size": 0x1000,
                    "source": "private/nvs-keys.bin",
                },
                "protectedState": {
                    "nvsEncrypted": True,
                    "offset": 0x830000,
                    "size": 0x40000,
                    "source": "private/rangelink-nvs.bin",
                },
            },
            "factoryReleaseBindingSha256": factory_release_binding_sha256(
                approved_release
            ),
            "generator": "RangeLink prepare_factory_bundle.py",
            "generatorVersion": "test",
            "hardwareMutationsPerformed": False,
            "initialStateSha256": "43" * 32,
            "initialState": {
                "compilerIdentitySha256": "4b" * 32,
                "otaPublicKeySec1Sha256": "48" * 32,
                "otaPublicKeySpkiSha256": "49" * 32,
                "schema": 1,
                "sourceManifestSha256": "4c" * 32,
                "wifiPskSha256": "4d" * 32,
                "wifiSecurity2SaltSha256": "4e" * 32,
                "wifiSecurity2VerifierSha256": "4f" * 32,
                "wifiSsidSha256": "50" * 32,
            },
            "minimumSecureVersion": 3,
            "migrationSeed": {"schema": 1},
            "productCaSha256": "44" * 32,
            "productCaSpkiSha256": TEST_PRODUCT_TRUST_ANCHOR.spki_sha256,
            "productTrustAnchorEvidenceSha256": TEST_PRODUCT_TRUST_ANCHOR.evidence_sha256,
            "recoveryPublicKeySha256": "51" * 32,
            "releaseSpecSha256": release_spec_sha256,
            "remainingExternalGates": ["test fixture"],
            "schema": 1,
            "softwareVersion": "9",
            "status": "prepared-not-flashed",
            "wifiSetupSecretSha256": hashlib.sha256(
                b"fixture-softap-secret-01"
            ).hexdigest(),
        }
        factory_manifest_path = self.factory_bundle / "factory-bundle.json"
        factory_manifest_path.write_text(
            json.dumps(factory_manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(factory_manifest_path, 0o600)
        factory_manifest_bytes = factory_manifest_path.read_bytes()
        factory_bundle_sha256 = hashlib.sha256(factory_manifest_bytes).hexdigest()
        self.bundle_validator_patch = mock.patch(
            "verify_device_production_readback.validate_bundle",
            side_effect=lambda root: json.loads(
                (Path(root) / "factory-bundle.json").read_bytes()
            ),
        )
        self.bundle_validator_patch.start()

        self.factory_dry_run = self.root / "factory-dry-run"
        (self.factory_dry_run / "images").mkdir(parents=True, mode=0o700)
        os.chmod(self.factory_dry_run, 0o700)
        dry_sources = {
            "bootloader": self.signed_bootloader_source,
            "partition-table": b"partition source",
            "nvs-keys": factory_nvs_keys,
            "otadata": b"boot app0 source".ljust(0x2000, b"\xff"),
            "ota_0": self.signed_image_source,
            "rangelink": factory_protected_nvs,
        }
        dry_outputs = {
            "bootloader": b"encrypted signed bootloader",
            "partition-table": b"encrypted partition table",
            "nvs-keys": b"encrypted nvs keys".ljust(0x1000, b"\xa5"),
            "otadata": b"encrypted boot app0".ljust(0x2000, b"\xa5"),
            "ota_0": b"encrypted signed application",
            "rangelink": factory_protected_nvs,
        }
        source_ids = {
            "bootloader": "approved-release/signed-bootloader",
            "partition-table": "approved-build/partitions.bin",
            "nvs-keys": "factory-bundle/private/nvs-keys.bin",
            "otadata": "approved-build/boot_app0.bin",
            "ota_0": "approved-release/image.sbv2.bin",
            "rangelink": "factory-bundle/private/rangelink-nvs.bin",
        }
        layouts = {
            "bootloader": (0x1000, 0xF000),
            "partition-table": (0x10000, 0x1000),
            "nvs-keys": (0x17000, 0x1000),
            "otadata": (0x18000, 0x2000),
            "ota_0": (0x30000, 0x400000),
            "rangelink": (0x830000, 0x40000),
        }
        image_records = []
        for name, (offset, region_size) in layouts.items():
            value = dry_outputs[name]
            output = f"images/{name}.bin"
            path = self.factory_dry_run / output
            path.write_bytes(value)
            os.chmod(path, 0o600)
            record = {
                "name": name,
                "offset": offset,
                "offsetHex": f"0x{offset:06x}",
                "output": output,
                "outputSha256": hashlib.sha256(value).hexdigest(),
                "outputSize": len(value),
                "regionSize": region_size,
                "sourceId": source_ids[name],
                "sourceSha256": hashlib.sha256(dry_sources[name]).hexdigest(),
                "sourceSize": len(dry_sources[name]),
                "transforms": (
                    ["esp-idf-nvs-aes-xts-encrypted-in-bundle"]
                    if name == "rangelink"
                    else (
                        [
                            (
                                "approved-production-release-sbv2-external-signature"
                                if name == "ota_0"
                                else "approved-production-bootloader-sbv2-external-signature"
                            ),
                            f"esp32-flash-encryption-address-0x{offset:x}",
                        ]
                        if name in {"bootloader", "ota_0"}
                        else [f"esp32-flash-encryption-address-0x{offset:x}"]
                    )
                ),
            }
            record[
                "signedPlaintextSha256"
                if name in {"bootloader", "ota_0"}
                else "flashPlaintextSha256"
            ] = hashlib.sha256(dry_sources[name]).hexdigest()
            image_records.append(record)
        normalized_efuses = validate_pristine_esp32_efuses(pristine_efuse_summary())
        planned_changes = planned_efuse_changes(
            normalized_efuses,
            "32" * 32,
            self.secure_boot_digest,
            3,
        )
        dry_plan = {
            "approvedRelease": approved_release,
            "authorizationRequiredBeforeHardwareMutation": True,
            "board": {
                "boardId": board_id_label,
                "bundleManifestSha256": factory_bundle_sha256,
                "chipRevisionMajor": 3,
                "codingScheme": "NONE (BLK1-3 len=256 bits)",
                "mac": "7C:DF:A1:23:45:67",
            },
            "createdAt": "2026-08-26T23:30:00+00:00",
            "efuseSnapshot": normalized_efuses,
            "eraseWriteBurnCommandsGenerated": False,
            "factoryLifecycle": factory_policy_record(),
            "flashImages": image_records,
            "flashLayout": complete_flash_layout(),
            "flashSize": 0x1000000,
            "generator": "RangeLink prepare_factory_dry_run.py",
            "generatorVersion": "test",
            "hardwareMutationPerformed": False,
            "hardwareRead": {
                "efuseSummary": {"kind": "operator-supplied-json"},
                "flashIdentity": {
                    "kind": "operator-supplied-offline-size",
                    "sizeBytes": 0x1000000,
                },
            },
            "keys": {
                "flashEncryptionKeyPerDevice": True,
                "flashEncryptionKeySha256": "32" * 32,
                "flashEncryptionKeySource": "operator-private-immutable-snapshot",
                "secureBootDigestHex": self.secure_boot_digest,
                "secureBootPublicKeySha256": "33" * 32,
                "secureBootScheme": "RSA-3072 Secure Boot v2",
                "secureBootSigningMode": "external-hsm-approved-artifacts-only",
            },
            "plannedEfuseChanges": planned_changes,
            "requiredExecutionOrder": factory_required_execution_order(),
            "schema": 2,
            "status": "dry-run-prepared-not-authorized",
            "stopConditions": ["fixture"],
            "tools": {"fixture": True},
        }
        dry_plan_path = self.factory_dry_run / "factory-dry-run.json"
        dry_plan_path.write_text(
            json.dumps(dry_plan, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        os.chmod(dry_plan_path, 0o600)
        dry_plan_bytes = dry_plan_path.read_bytes()
        dry_run_sha256 = hashlib.sha256(dry_plan_bytes).hexdigest()

        context = {
            "boardIdHex": board_id,
            "buildEvidenceSha256": "31" * 32,
            "ceremonyIdHex": ceremony_id,
            "factoryBundleJsonSha256": factory_bundle_sha256,
            "factoryDryRunJsonSha256": dry_run_sha256,
            "releaseJsonSha256": hashlib.sha256(
                self.release_path.read_bytes()
            ).hexdigest(),
            "releaseSpecSha256": release_spec_sha256,
            "secureVersion": 3,
            "signedBootloaderSha256": self.signed_bootloader_sha256,
            "signedImageSha256": self.signed_image_sha256,
            "softwareVersion": 9,
        }
        runtime = {
            "boardIdHex": board_id,
            "bootCounter": 8,
            "bootNonceHex": "22" * 32,
            "ceremonyIdHex": ceremony_id,
            "challengeNonceHex": "21" * 32,
            "hardwareSecureFloor": 3,
            "hardwareSecurity": factory_policy_record()["runtimeSecurityStatus"],
            "observedAtUtc": "2026-08-27T00:00:02Z",
            "offlineHealthPassed": True,
            "persistentInstalledSoftwareVersion": 9,
            "persistentMinimumSecureVersion": 3,
            "receiptDomain": RUNTIME_RECEIPT_DOMAIN.decode("ascii"),
            "releaseJsonSha256": hashlib.sha256(
                self.release_path.read_bytes()
            ).hexdigest(),
            "result": "passed",
            "runningImageSha256": self.signed_image_sha256,
            "runningOtaState": "VALID",
            "runningSecureVersion": 3,
        }
        self.factory_artifacts = self.root / "factory-artifacts"
        self.factory_artifacts.mkdir(mode=0o700)
        review = {
            "approved": True,
            "approvedAtUtc": "2026-08-26T23:59:57Z",
            "approvalNonceHex": "51" * 32,
            "context": context,
            "finalAtomicBatchId": "final-uart-and-shared-write-protect-v1",
            "plannedEfuseChangesSha256": hashlib.sha256(
                canonical_json(planned_changes)
            ).hexdigest(),
            "recordType": "approved-efuse-batch-review-v1",
            "requiredFinalWrDisMask": 0xF58D,
            "requiredPrefinalWrDisMask": FACTORY_WR_DIS_PREFINAL_MASK,
            "schema": 1,
        }
        review_bytes = canonical_json(review)
        review_sha256 = hashlib.sha256(review_bytes).hexdigest()
        prelock_efuses = copy.deepcopy(efuses)
        prelock_efuses["UART_DOWNLOAD_DIS"] = False
        prelock_efuses["WR_DIS"]["value"] = FACTORY_WR_DIS_PREFINAL_MASK
        prelock = {
            "approvalNonceHex": "51" * 32,
            "approvedEfuseBatchReviewSha256": review_sha256,
            "context": context,
            "observedAtUtc": "2026-08-26T23:59:58Z",
            "observedEfuses": prelock_efuses,
            "recordType": "prelock-execution-readback-v1",
            "result": "passed",
            "schema": 1,
        }
        expected_flash_images = []
        for record in sorted(image_records, key=lambda item: item["offset"]):
            plaintext_key = (
                "signedPlaintextSha256"
                if record["name"] in {"bootloader", "ota_0"}
                else "flashPlaintextSha256"
            )
            expected_flash_images.append(
                {
                    "ciphertextSha256": record["outputSha256"],
                    "name": record["name"],
                    "offset": record["offset"],
                    "readbackResult": "passed",
                    "size": record["outputSize"],
                    "verifiedPlaintextSha256": record[plaintext_key],
                }
            )
        flash_readback = {
            "context": context,
            "flashEncryptionKeySha256": "32" * 32,
            "images": expected_flash_images,
            "observedAtUtc": "2026-08-26T23:59:59Z",
            "recordType": "encrypted-flash-readback-manifest-v1",
            "result": "passed",
            "schema": 1,
        }
        uart_receipt = {
            "after": {"UART_DOWNLOAD_DIS": True, "WR_DIS": 0xF58D},
            "approvalNonceHex": "51" * 32,
            "approvedEfuseBatchReviewSha256": review_sha256,
            "atomicBatchId": "final-uart-and-shared-write-protect-v1",
            "before": {
                "UART_DOWNLOAD_DIS": False,
                "WR_DIS": FACTORY_WR_DIS_PREFINAL_MASK,
            },
            "context": context,
            "executedAtUtc": "2026-08-27T00:00:00Z",
            "executionNonceHex": "52" * 32,
            "recordType": "final-uart-efuse-batch-receipt-v1",
            "result": "passed",
            "schema": 1,
        }
        uart_bytes = canonical_json(uart_receipt)
        final_readback = {
            "context": context,
            "finalUartEfuseBatchReceiptSha256": hashlib.sha256(
                uart_bytes
            ).hexdigest(),
            "observedAtUtc": "2026-08-27T00:00:01Z",
            "observedEfuses": efuses,
            "recordType": "final-all-efuse-readback-v1",
            "result": "passed",
            "schema": 1,
        }
        runtime_transcript = {
            "bootCounter": runtime["bootCounter"],
            "bootNonceHex": runtime["bootNonceHex"],
            "challengeNonceHex": runtime["challengeNonceHex"],
            "context": context,
            "hardwareSecureFloor": runtime["hardwareSecureFloor"],
            "hardwareSecurity": runtime["hardwareSecurity"],
            "observedAtUtc": runtime["observedAtUtc"],
            "offlineHealthPassed": runtime["offlineHealthPassed"],
            "persistentInstalledSoftwareVersion": runtime[
                "persistentInstalledSoftwareVersion"
            ],
            "persistentMinimumSecureVersion": runtime[
                "persistentMinimumSecureVersion"
            ],
            "recordType": "post-lock-runtime-transcript-v1",
            "result": runtime["result"],
            "runningImageSha256": runtime["runningImageSha256"],
            "runningOtaState": runtime["runningOtaState"],
            "runningSecureVersion": runtime["runningSecureVersion"],
            "schema": 1,
        }
        artifact_values = {
            "approved-efuse-batch-review.json": review_bytes,
            "factory-bundle.json": factory_manifest_bytes,
            "factory-dry-run.json": dry_plan_bytes,
            "encrypted-flash-readback-manifest.json": canonical_json(flash_readback),
            "final-all-efuse-readback.json": canonical_json(final_readback),
            "final-uart-efuse-batch-receipt.json": uart_bytes,
            "nvs-keys.ciphertext.bin": dry_outputs["nvs-keys"],
            "post-lock-runtime-transcript.json": canonical_json(runtime_transcript),
            "prelock-execution-readback.json": canonical_json(prelock),
            "protected-nvs.ciphertext.bin": factory_protected_nvs,
        }
        for name, value in artifact_values.items():
            path = self.factory_artifacts / name
            path.write_bytes(value)
            os.chmod(path, 0o600)
        artifact_hashes = {
            name: hashlib.sha256(value).hexdigest()
            for name, value in artifact_values.items()
        }
        runtime["runtimeTranscriptSha256"] = artifact_hashes[
            "post-lock-runtime-transcript.json"
        ]
        runtime["boardSignatureHex"] = self.raw_signature(
            self.board_private,
            RUNTIME_RECEIPT_DOMAIN,
            canonical_json(runtime),
        )
        self.base = {
            "boardIdentity": {
                "boardIdHex": board_id,
                "boardIdentityPublicKeySha256": hashlib.sha256(board_der).hexdigest(),
                "chipIdentitySha256": _chip_identity_sha256(mac_hex, 3, 0),
                "codingScheme": 0,
                "efuseMacHex": mac_hex,
                "factoryBundleJsonSha256": factory_bundle_sha256,
                "waferVersionMajor": 3,
            },
            "ceremonyIdHex": ceremony_id,
            "factoryExecution": {
                "approvedEfuseBatchReviewSha256": artifact_hashes[
                    "approved-efuse-batch-review.json"
                ],
                "dryRunJsonSha256": artifact_hashes["factory-dry-run.json"],
                "encryptedFlashReadbackManifestSha256": artifact_hashes[
                    "encrypted-flash-readback-manifest.json"
                ],
                "flashEncryptionKeySha256": "32" * 32,
                "finalAllEfuseReadbackSha256": artifact_hashes[
                    "final-all-efuse-readback.json"
                ],
                "finalUartEfuseBatchReceiptSha256": artifact_hashes[
                    "final-uart-efuse-batch-receipt.json"
                ],
                "nvsKeysCiphertextSha256": artifact_hashes[
                    "nvs-keys.ciphertext.bin"
                ],
                "preLockExecutionReadbackSha256": artifact_hashes[
                    "prelock-execution-readback.json"
                ],
                "protectedNvsCiphertextSha256": artifact_hashes[
                    "protected-nvs.ciphertext.bin"
                ],
            },
            "factoryAuthorityPublicKeySpkiSha256": hashlib.sha256(der).hexdigest(),
            "factoryStage": READBACK_STAGE,
            "finalEfuseReadbackAtUtc": "2026-08-27T00:00:01Z",
            "observedEfuses": efuses,
            "release": {
                "releaseJsonSha256": hashlib.sha256(
                    self.release_path.read_bytes()
                ).hexdigest(),
                "releaseSpecSha256": release_spec_sha256,
                "secureBootEfuseKeyDigestHex": self.secure_boot_digest,
                "secureVersion": 3,
                "signedImageSha256": self.signed_image_sha256,
                "unsignedLogicalImageSha256": self.unsigned_image_sha256,
            },
            "runtimeAcceptance": runtime,
            "schema": READBACK_SCHEMA,
            "signedAtUtc": "2026-08-27T00:00:03Z",
            "signatureDomain": READBACK_SIGNATURE_DOMAIN.decode("ascii"),
        }
        self.freshness_path = self.root / "freshness-context.json"
        self.freshness_path.write_bytes(
            canonical_json(
                {
                    "boardIdHex": board_id,
                    "ceremonyIdHex": ceremony_id,
                    "minimumExclusiveBootCounter": 7,
                    "runtimeChallengeNonceHex": "21" * 32,
                    "schema": 1,
                }
            )
        )
        os.chmod(self.freshness_path, 0o600)

    def tearDown(self) -> None:
        self.bundle_validator_patch.stop()
        self.temporary.cleanup()

    @staticmethod
    def raw_signature(
        private: ec.EllipticCurvePrivateKey, domain: bytes, tbs: bytes
    ) -> str:
        der_signature = private.sign(domain + tbs, ec.ECDSA(hashes.SHA256()))
        r, s = decode_dss_signature(der_signature)
        if s > P256_ORDER // 2:
            s = P256_ORDER - s
        return (r.to_bytes(32, "big") + s.to_bytes(32, "big")).hex()

    def resign_runtime(self, record: dict[str, object]) -> None:
        runtime = record["runtimeAcceptance"]
        assert isinstance(runtime, dict)
        tbs = dict(runtime)
        tbs.pop("boardSignatureHex", None)
        runtime["boardSignatureHex"] = self.raw_signature(
            self.board_private, RUNTIME_RECEIPT_DOMAIN, canonical_json(tbs)
        )

    def evidence(self, record: dict[str, object], name: str = "readback.json") -> Path:
        tbs = canonical_json(record)
        signed = dict(record)
        signed["signatureHex"] = self.raw_signature(
            self.private, READBACK_SIGNATURE_DOMAIN, tbs
        )
        path = self.root / name
        path.write_bytes(canonical_json(signed))
        os.chmod(path, 0o600)
        return path

    def test_signed_post_lock_readback_is_accepted(self) -> None:
        result = verify_device_production_readback(
            self.evidence(self.base),
            self.public_path,
            self.board_public_path,
            self.release_path,
            self.factory_bundle,
            self.factory_dry_run,
            self.factory_artifacts,
            self.freshness_path,
            self.cryptographically_approved_release,
        )
        self.assertEqual(result["factoryStage"], READBACK_STAGE)

    def test_public_readback_boundary_revalidates_independent_release_authorities(
        self,
    ) -> None:
        evidence = self.evidence(self.base, "authorized-public-boundary.json")
        with mock.patch(
            "verify_device_production_readback.validate_approved_factory_release",
            return_value=self.cryptographically_approved_release,
        ) as validator:
            result = verify_authorized_device_production_readback(
                evidence,
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.root / "approved-release-bundle",
                self.root / "approved-build-output",
                self.root / "approved-signed-bootloader.bin",
                self.root / "secure-boot-public.pem",
                self.root / "ota-public.pem",
                self.root / "trusted-builder-authority-public.pem",
                self.root / "espsecure",
            )
        self.assertEqual(result["factoryStage"], READBACK_STAGE)
        validator.assert_called_once()

    def test_self_asserted_factory_binding_cannot_replace_release_authority(self) -> None:
        forged = copy.deepcopy(self.cryptographically_approved_release)
        forged.binding["signedImageSha256"] = "ff" * 32
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(self.base, "forged-approved-binding.json"),
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                forged,
            )

    def test_ordinal_gate_is_not_an_accepted_field(self) -> None:
        record = copy.deepcopy(self.base)
        record["gate"] = 12
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(record, "gate.json"),
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )

    def test_board_identity_sec1_key_shape_and_curve_are_strict(self) -> None:
        wrong_private = ec.generate_private_key(ec.SECP256R1())
        cases = {
            "truncated": b"\x04" + b"\x01" * 63,
            "compressed": wrong_private.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.CompressedPoint,
            ),
            "off-curve": b"\x04" + b"\xff" * 64,
            "wrong-valid-key": wrong_private.public_key().public_bytes(
                serialization.Encoding.X962,
                serialization.PublicFormat.UncompressedPoint,
            ),
        }
        for index, (name, value) in enumerate(cases.items()):
            path = self.root / f"board-key-{index}-{name}.bin"
            path.write_bytes(value)
            os.chmod(path, 0o600)
            with self.subTest(name=name), self.assertRaises(DeviceReadbackError):
                verify_device_production_readback(
                    self.evidence(self.base, f"board-key-{index}.json"),
                    self.public_path,
                    path,
                    self.release_path,
                    self.factory_bundle,
                    self.factory_dry_run,
                    self.factory_artifacts,
                    self.freshness_path,
                    self.cryptographically_approved_release,
                )

    def test_full_efuse_and_key_protection_negative_matrix(self) -> None:
        cases = (
            ("uart", ("UART_DOWNLOAD_DIS",), False),
            ("secure-boot-v1", ("ABS_DONE_0",), True),
            ("secure-boot-v2", ("ABS_DONE_1",), False),
            ("flash-count", ("FLASH_CRYPT_CNT",), 0x3F),
            ("flash-config", ("FLASH_CRYPT_CONFIG",), 0xE),
            ("block1-readable", ("BLOCK1", "readable"), True),
            ("block2-digest", ("BLOCK2", "valueHex"), "ff" * 32),
            ("rd-dis", ("RD_DIS", "value"), 0),
            ("wr-dis-security-protection", ("WR_DIS", "value"), 0x0189),
            ("wr-dis-unapproved-extra", ("WR_DIS", "value"), 0xF58F),
            ("wr-dis-secure-version", ("WR_DIS", "value"), 0xF78D),
            ("secure-floor-raw", ("SECURE_VERSION", "rawValue"), 0x3),
            ("secure-floor-bool", ("SECURE_VERSION", "effectiveVersion"), True),
            ("cache", ("DIS_CACHE",), True),
        )
        for index, (name, path, value) in enumerate(cases):
            with self.assertRaises(DeviceReadbackError):
                record = copy.deepcopy(self.base)
                cursor = record["observedEfuses"]
                assert isinstance(cursor, dict)
                for component in path[:-1]:
                    cursor = cursor[component]
                    assert isinstance(cursor, dict)
                cursor[path[-1]] = value
                verify_device_production_readback(
                    self.evidence(record, f"efuse-{index}-{name}.json"),
                    self.public_path,
                    self.board_public_path,
                    self.release_path,
                    self.factory_bundle,
                    self.factory_dry_run,
                    self.factory_artifacts,
                    self.freshness_path,
                    self.cryptographically_approved_release,
                )

    def test_runtime_receipt_requires_board_signature_nonce_and_all_security(self) -> None:
        cases = (
            ("static-code", "receiptDomain", "rangelink-runtime-acceptance-v1"),
            ("image", "runningImageSha256", "ff" * 32),
            ("floor", "hardwareSecureFloor", 2),
            ("offline", "offlineHealthPassed", False),
            ("transcript", "runtimeTranscriptSha256", "ff" * 32),
        )
        for index, (name, field, value) in enumerate(cases):
            record = copy.deepcopy(self.base)
            record["runtimeAcceptance"][field] = value
            self.resign_runtime(record)
            with self.assertRaises(DeviceReadbackError):
                verify_device_production_readback(
                    self.evidence(record, f"runtime-{index}-{name}.json"),
                    self.public_path,
                    self.board_public_path,
                    self.release_path,
                    self.factory_bundle,
                    self.factory_dry_run,
                    self.factory_artifacts,
                    self.freshness_path,
                    self.cryptographically_approved_release,
                )
        record = copy.deepcopy(self.base)
        record["runtimeAcceptance"]["hardwareSecurity"]["nvsKeysLoaded"] = 1
        self.resign_runtime(record)
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(record, "runtime-hardware.json"),
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )
        record = copy.deepcopy(self.base)
        del record["runtimeAcceptance"]["boardSignatureHex"]
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(record, "runtime-unsigned.json"),
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )

    def test_runtime_must_follow_final_readback_and_precede_factory_signature(self) -> None:
        record = copy.deepcopy(self.base)
        record["runtimeAcceptance"]["observedAtUtc"] = "2026-08-26T23:59:59Z"
        self.resign_runtime(record)
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(record, "chronology.json"),
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )

    def test_final_uart_batch_execution_evidence_is_required(self) -> None:
        for index, value in enumerate((True, "00" * 32)):
            record = copy.deepcopy(self.base)
            record["factoryExecution"][
                "finalUartEfuseBatchReceiptSha256"
            ] = value
            with self.assertRaises(DeviceReadbackError):
                verify_device_production_readback(
                    self.evidence(record, f"uart-batch-{index}.json"),
                    self.public_path,
                    self.board_public_path,
                    self.release_path,
                    self.factory_bundle,
                    self.factory_dry_run,
                    self.factory_artifacts,
                    self.freshness_path,
                    self.cryptographically_approved_release,
                )
        receipt = self.factory_artifacts / "final-uart-efuse-batch-receipt.json"
        receipt.write_bytes(b"tampered final batch receipt\n")
        os.chmod(receipt, 0o600)
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(self.base, "uart-batch-file-tamper.json"),
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )

    def test_release_or_board_identity_tamper_fails_signature(self) -> None:
        evidence = self.evidence(self.base, "tamper.json")
        value = json.loads(evidence.read_bytes())
        value["boardIdentity"]["boardIdHex"] = "03" * 16
        evidence.write_bytes(canonical_json(value))
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                evidence,
                self.public_path,
                self.board_public_path,
                self.release_path,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )
        other_release = self.root / "other-release.json"
        other_release.write_bytes(canonical_json({"releaseClass": "preproduction"}))
        os.chmod(other_release, 0o600)
        with self.assertRaises(DeviceReadbackError):
            verify_device_production_readback(
                self.evidence(self.base, "other.json"),
                self.public_path,
                self.board_public_path,
                other_release,
                self.factory_bundle,
                self.factory_dry_run,
                self.factory_artifacts,
                self.freshness_path,
                self.cryptographically_approved_release,
            )


if __name__ == "__main__":
    unittest.main()
