from __future__ import annotations

import copy
import hashlib
import json
import os
import shutil
import shlex
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed


SCRIPT_DIR = Path(__file__).resolve().parents[1]
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

# Assembled at import time so the PEM header never appears as a contiguous
# literal in this source file. The production artifact scanner treats a bare
# private-key header as a finding, and that rule stays strict; a test that
# proves staged release artifacts contain no key must not embed the header it
# searches for.
_PEM_PRIVATE_KEY_MARKERS = tuple(
    b"-----BEGIN " + prefix + b"PRIVATE KEY" + b"-----"
    for prefix in (b"", b"RSA ")
)
TEST_DIR = Path(__file__).resolve().parent
if str(TEST_DIR) not in sys.path:
    sys.path.insert(0, str(TEST_DIR))

import ota_release_common  # noqa: E402
from ota_release_common import (  # noqa: E402
    MANIFEST_SIGNATURE_DOMAIN,
    P256_ORDER,
    OtaReleaseError,
    canonical_json,
    create_manifest_tbs_request,
    create_release_bundle,
    locate_tool,
    parse_release_spec,
    sign_manifest_tbs,
    sign_release_attestation,
    sign_trusted_builder_attestation,
    sign_trusted_builder_authority_policy,
    validate_release_directory,
)
from factory_dry_run_common import run_espsecure  # noqa: E402
from factory_release_binding import (  # noqa: E402
    FactoryDryRunError,
    factory_release_binding_sha256,
    validate_approved_factory_release,
    validate_factory_release_build_binding,
)
from production_build_contract import (  # noqa: E402
    BUILD_OUTPUT_FILES,
    CANONICAL_PARTITIONS,
    PARTITION_ENTRY,
    PARTITION_MAGIC,
    PARTITION_MD5_MAGIC,
    PARTITION_TABLE_SIZE,
)
from product_trust_anchor import (  # noqa: E402
    factory_identity_authority_from_public_key,
    generated_product_trust_anchor_header,
)
from trust_anchor_fixture import (  # noqa: E402
    TEST_FACTORY_IDENTITY_AUTHORITY,
    TEST_PRODUCT_TRUST_ANCHOR,
)


PASSWORD = b"range-link-test-only-password"
PRODUCT = bytes.fromhex("524c320045535033325752564457334b")

_REAL_CREATE_MANIFEST_TBS_REQUEST = create_manifest_tbs_request
_REAL_CREATE_RELEASE_BUNDLE = create_release_bundle
_REAL_VALIDATE_RELEASE_DIRECTORY = validate_release_directory
_REAL_VALIDATE_APPROVED_FACTORY_RELEASE = validate_approved_factory_release
_DEFAULT_TRUSTED_BUILDER_ATTESTATION: Path | None = None
_DEFAULT_TRUSTED_BUILDER_AUTHORITY: Path | None = None
_DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY: Path | None = None


def create_manifest_tbs_request(**arguments: object) -> Path:
    arguments.setdefault(
        "trusted_builder_attestation_path",
        _DEFAULT_TRUSTED_BUILDER_ATTESTATION,
    )
    arguments.setdefault(
        "trusted_builder_authority_public_key_path",
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY,
    )
    arguments.setdefault(
        "trusted_builder_authority_policy_path",
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY,
    )
    return _REAL_CREATE_MANIFEST_TBS_REQUEST(**arguments)


def create_release_bundle(**arguments: object) -> Path:
    arguments.setdefault(
        "trusted_builder_attestation_path",
        _DEFAULT_TRUSTED_BUILDER_ATTESTATION,
    )
    arguments.setdefault(
        "trusted_builder_authority_public_key_path",
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY,
    )
    arguments.setdefault(
        "trusted_builder_authority_policy_path",
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY,
    )
    return _REAL_CREATE_RELEASE_BUNDLE(**arguments)


def validate_release_directory(*arguments: object, **keywords: object) -> dict[str, object]:
    keywords.setdefault(
        "trusted_builder_authority_public_key_path",
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY,
    )
    return _REAL_VALIDATE_RELEASE_DIRECTORY(*arguments, **keywords)


def validate_approved_factory_release(
    *arguments: object, **keywords: object
) -> object:
    keywords.setdefault(
        "trusted_builder_authority_public_key",
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY,
    )
    return _REAL_VALIDATE_APPROVED_FACTORY_RELEASE(*arguments, **keywords)


def _canonical_test_boot_app0() -> bytes:
    value = bytearray(b"\xff" * 0x2000)
    for index, sequence in enumerate((1, 0)):
        crc = zlib.crc32(struct.pack("<I", sequence), 0xFFFFFFFF) & 0xFFFFFFFF
        struct.pack_into(
            "<I20sII",
            value,
            index * 0x1000,
            sequence,
            b"\xff" * 20,
            0xFFFFFFFF,
            crc,
        )
    return bytes(value)


def _canonical_test_partitions() -> bytes:
    entries = b"".join(
        PARTITION_ENTRY.pack(
            PARTITION_MAGIC,
            entry_type,
            subtype,
            offset,
            size,
            label.encode("ascii").ljust(16, b"\x00"),
            flags,
        )
        for entry_type, subtype, offset, size, label, flags in CANONICAL_PARTITIONS
    )
    return (
        entries
        + PARTITION_MD5_MAGIC
        + hashlib.md5(entries, usedforsecurity=False).digest()
    ).ljust(PARTITION_TABLE_SIZE, b"\xff")

TEST_SOURCE_MANIFEST = b'{"schema":2}\n'
TEST_TOOLCHAIN_MANIFEST = b'{"schema":1}\n'
TEST_BUILD_INVOCATION = {
    "nonce": "77" * 32,
    "producerVersion": "rangelink-production-build-contract-v4",
    "startedAtUtc": "2026-08-27T00:00:00Z",
}
TEST_BUILD_SOURCE = {
    "gitHead": "88" * 20,
    "dirtyTreeSha256": "99" * 32,
    "inputManifestSha256": hashlib.sha256(TEST_SOURCE_MANIFEST).hexdigest(),
    "sourceDateEpoch": "1787788800",
}
TEST_BUILD_TOOLCHAIN = {
    "builderImageDigest": "not-applicable-local-owner-cache",
    "executionPolicy": "owner-cache-prepost-audited",
    "platformioVersion": "test-fixture-platformio",
    "pythonVersion": "test-fixture-python",
    "packageLockSha256": "bb" * 32,
    "resolvedPackagesSha256": hashlib.sha256(TEST_TOOLCHAIN_MANIFEST).hexdigest(),
}
TEST_BUILD_CONTEXT_RECORD = {
    "buildRoot": {"device": 1, "inode": 1, "pathSha256": "a1" * 32},
    "buildWorkspace": {"device": 1, "inode": 2, "pathSha256": "a2" * 32},
    "buildRootPolicy": "clean-git",
    "invocation": TEST_BUILD_INVOCATION,
    "producerVersion": "rangelink-production-build-contract-v4",
    "schema": 2,
    "source": TEST_BUILD_SOURCE,
    "sourceSnapshot": {"device": 1, "inode": 3, "pathSha256": "a3" * 32},
    "toolchain": TEST_BUILD_TOOLCHAIN,
}
TEST_BUILD_CONTEXT = canonical_json(TEST_BUILD_CONTEXT_RECORD)
TEST_BUILD_ARTIFACTS = {
    "bootApp0": _canonical_test_boot_app0(),
    "bootloader": b"RangeLink test bootloader",
    "bootloaderElf": b"RangeLink test bootloader ELF",
    "bootloaderMap": b"RangeLink test bootloader map",
    "buildContext": TEST_BUILD_CONTEXT,
    "buildNinja": b"RangeLink test Ninja graph",
    "compileCommands": b"[]\n",
    "elf": b"RangeLink test ELF",
    "map": b"RangeLink test map",
    "partitions": _canonical_test_partitions(),
}
TEST_PLATFORMIO = b"[platformio]\n"
TEST_TRUST_HEADER = generated_product_trust_anchor_header(
    TEST_PRODUCT_TRUST_ANCHOR, TEST_FACTORY_IDENTITY_AUTHORITY
)
TEST_SDKCONFIG = (
    b"CONFIG_BOOTLOADER_APP_SECURE_VERSION=3\n"
    b"CONFIG_APP_SECURE_VERSION=3\n"
)
def write_private(path: Path, value: bytes) -> None:
    path.write_bytes(value)
    os.chmod(path, 0o600)


def descriptor(
    *,
    software_version: int = 9,
    secure_version: int = 3,
    role: int = 1,
    reader: int = 5,
    writer: int = 4,
    readable: int = 0x18,
) -> bytes:
    value = bytearray(64)
    value[:4] = b"RLIC"
    struct.pack_into(">H", value, 4, 1)
    struct.pack_into(">H", value, 6, 64)
    value[8] = role
    struct.pack_into(">H", value, 10, reader)
    struct.pack_into(">H", value, 12, writer)
    struct.pack_into(">H", value, 14, 1)
    struct.pack_into(">H", value, 16, 1)
    struct.pack_into(">I", value, 18, 0)
    struct.pack_into(">I", value, 22, readable)
    struct.pack_into(">Q", value, 26, software_version)
    struct.pack_into(">I", value, 34, secure_version)
    value[38:54] = PRODUCT
    return bytes(value)


def esp_image(
    *,
    secure_version: int = 3,
    contract: bytes | None = None,
    second_contract: bytes | None = None,
    marker: int = 0,
    trust_anchor_descriptor: bytes | None = None,
) -> bytes:
    contract = contract if contract is not None else descriptor(secure_version=secure_version)
    header = bytearray(24)
    header[0] = 0xE9
    header[1] = 1
    struct.pack_into("<H", header, 12, 0)  # ESP32 chip ID
    header[23] = 1  # appended SHA-256
    segment = bytearray(1280)
    struct.pack_into("<I", segment, 0, 0xABCD5432)
    struct.pack_into("<I", segment, 4, secure_version)
    segment[100] = marker
    segment[320 : 320 + len(contract)] = contract
    if second_contract is not None:
        segment[416 : 416 + len(second_contract)] = second_contract
    trust_descriptor = (
        trust_anchor_descriptor
        if trust_anchor_descriptor is not None
        else TEST_PRODUCT_TRUST_ANCHOR.descriptor()
    )
    segment[640 : 640 + len(trust_descriptor)] = trust_descriptor
    segment_header = struct.pack("<II", 0x3F400020, len(segment))
    value = bytearray(header + segment_header + segment)
    checksum = 0xEF
    for byte in segment:
        checksum ^= byte
    checksum_offset = ((len(value) + 1 + 15) // 16) * 16 - 1
    value.extend(b"\x00" * (checksum_offset + 1 - len(value)))
    value[checksum_offset] = checksum
    value.extend(hashlib.sha256(value).digest())
    return bytes(value)


def signed_sbv2_blob(value: bytes, key: rsa.RSAPrivateKey) -> bytes:
    padded_size = (
        (len(value) + ota_release_common.SBV2_SECTOR_BYTES - 1)
        // ota_release_common.SBV2_SECTOR_BYTES
        * ota_release_common.SBV2_SECTOR_BYTES
    )
    padded = value + b"\xff" * (padded_size - len(value))
    digest = hashlib.sha256(padded).digest()
    signature = key.sign(
        digest,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        Prehashed(hashes.SHA256()),
    )
    block_data = (
        bytes(
            (
                ota_release_common.SBV2_BLOCK_MAGIC,
                ota_release_common.SBV2_RSA_VERSION,
                0,
                0,
            )
        )
        + digest
        + ota_release_common._sbv2_rsa_key_fields(key.public_key())
        + signature[::-1]
    )
    block = (
        block_data
        + struct.pack("<I", zlib.crc32(block_data) & 0xFFFFFFFF)
        + b"\x00" * 16
    )
    return padded + block + b"\xff" * (
        ota_release_common.SBV2_SECTOR_BYTES - len(block)
    )


def build_evidence(
    spec: dict[str, object],
    image: bytes,
    contract: bytes | None = None,
    *,
    trusted: bool = False,
) -> dict[str, object]:
    contract = contract if contract is not None else descriptor()
    if spec["imageRole"] == 1:
        required_symbols = [
            "app_main",
            *ota_release_common.ROLE1_ALLOWED_EXACT_SYMBOLS,
            *ota_release_common.ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        ]
        forbidden_symbols = list(
            ota_release_common.ROLE1_FORBIDDEN_SYMBOL_PATTERNS
        )
        allowed_exact_symbols = list(
            ota_release_common.ROLE1_ALLOWED_EXACT_SYMBOLS
        )
        restricted_prefixes = list(
            ota_release_common.ROLE1_RESTRICTED_SYMBOL_PREFIXES
        )
    elif spec["imageRole"] == 2:
        required_symbols = [
            "app_main",
            *ota_release_common.ROLE2_REQUIRED_SYMBOL_PATTERNS,
        ]
        forbidden_symbols = list(
            ota_release_common.ROLE2_FORBIDDEN_SYMBOL_PATTERNS
        )
        allowed_exact_symbols = []
        restricted_prefixes = []
    else:
        if spec["imageRole"] != 3:
            raise AssertionError("unsupported test image role")
        required_symbols = [
            "app_main",
            *ota_release_common.ROLE3_REQUIRED_SYMBOL_PATTERNS,
        ]
        forbidden_symbols = list(
            ota_release_common.ROLE3_FORBIDDEN_SYMBOL_PATTERNS
        )
        allowed_exact_symbols = []
        restricted_prefixes = []
    fixture_toolchain = copy.deepcopy(TEST_BUILD_TOOLCHAIN)
    if trusted:
        # Model evidence emitted by a separate hermetic builder directly.  Do
        # not exercise the positive path by editing/resealing local evidence.
        fixture_toolchain = {
            **fixture_toolchain,
            "builderImageDigest": "sha256:" + "bc" * 32,
            "executionPolicy": ota_release_common.TOOLCHAIN_POLICY_HERMETIC,
        }
    fixture_build_context = copy.deepcopy(TEST_BUILD_CONTEXT_RECORD)
    fixture_build_context["toolchain"] = copy.deepcopy(fixture_toolchain)
    fixture_artifacts = dict(TEST_BUILD_ARTIFACTS)
    fixture_artifacts["buildContext"] = canonical_json(fixture_build_context)
    required_role_sources, forbidden_role_sources = (
        ota_release_common.role_compiled_translation_unit_authority(
            spec["imageRole"]
        )
    )
    allowed_role_sources = (
        ota_release_common.role_compiled_translation_unit_allowlist(
            spec["imageRole"]
        )
    )
    allowed_project_sources = (
        ota_release_common.role_project_owned_translation_unit_allowlist(
            spec["imageRole"]
        )
    )
    evidence = {
        "artifactPrivacy": ota_release_common.artifact_privacy_record(),
        "schema": 4,
        "environment": spec["environment"],
        "releaseSpecSha256": hashlib.sha256(canonical_json(spec)).hexdigest(),
        "externallySecureBootSigned": False,
        "factoryIdentityAuthority": copy.deepcopy(
            spec["factoryIdentityAuthority"]
        ),
        "factoryPolicy": ota_release_common.factory_policy_record(),
        "buildRootPolicy": "clean-git",
        "buildContext": fixture_build_context,
        "executionEvidence": {
            "actionPlanSha256": "60" * 32,
            "actionPlanSetSha256": "61" * 32,
            "buildInventorySha256": "62" * 32,
            "displayCount": 3,
            "executedWorkspaceTranslationUnitCount": len(allowed_project_sources) + 1,
            "executedWorkspaceTranslationUnitSetSha256": "6a" * 32,
            "flashPlan": [
                {
                    "image": {
                        "name": "bootloader.bin",
                        "sha256": hashlib.sha256(
                            TEST_BUILD_ARTIFACTS["bootloader"]
                        ).hexdigest(),
                        "size": len(TEST_BUILD_ARTIFACTS["bootloader"]),
                    },
                    "offset": "0x1000",
                },
                {
                    "image": {
                        "name": "partitions.bin",
                        "sha256": hashlib.sha256(
                            TEST_BUILD_ARTIFACTS["partitions"]
                        ).hexdigest(),
                        "size": len(TEST_BUILD_ARTIFACTS["partitions"]),
                    },
                    "offset": "0x10000",
                },
                {
                    "image": {
                        "name": "boot_app0.bin",
                        "sha256": hashlib.sha256(
                            TEST_BUILD_ARTIFACTS["bootApp0"]
                        ).hexdigest(),
                        "size": len(TEST_BUILD_ARTIFACTS["bootApp0"]),
                    },
                    "offset": "0x18000",
                },
                {
                    "image": {
                        "name": "firmware.bin",
                        "sha256": hashlib.sha256(image).hexdigest(),
                        "size": len(image),
                    },
                    "offset": "0x30000",
                },
            ],
            "forbiddenRoleTranslationUnitCount": len(forbidden_role_sources),
            "forbiddenRoleTranslationUnitSetSha256": (
                ota_release_common.role_compiled_translation_unit_set_sha256(
                    forbidden_role_sources
                )
            ),
            "graphSha256": "63" * 32,
            "localEvidencePolicy": (
                ota_release_common.TRUSTED_EXECUTION_EVIDENCE_POLICY
                if trusted
                else "owner-controlled-preproduction-nonsignable"
            ),
            "outputCount": 4,
            "outputManifestSha256": "64" * 32,
            "phaseChainSha256": "65" * 32,
            "phaseReceiptSha256": "66" * 32,
            "phaseReceiptSize": 4096,
            "phaseRecordCount": 7,
            "postCount": 3,
            "productionLibraryTranslationUnitCount": len(
                allowed_role_sources
            ),
            "productionLibraryTranslationUnitSetSha256": (
                ota_release_common.role_compiled_translation_unit_set_sha256(
                    allowed_role_sources
                )
            ),
            "projectOwnedTranslationUnitCount": len(allowed_project_sources),
            "projectOwnedTranslationUnitSetSha256": (
                ota_release_common.role_compiled_translation_unit_set_sha256(
                    allowed_project_sources
                )
            ),
            "productionSignable": trusted,
            "responseCount": 0,
            "requiredRoleTranslationUnitCount": len(required_role_sources),
            "requiredRoleTranslationUnitSetSha256": (
                ota_release_common.role_compiled_translation_unit_set_sha256(
                    required_role_sources
                )
            ),
            "schema": 3,
            # Every allowed workspace TU needs a compile action. Derive this
            # fixture count as sources are added; keep the release guard intact.
            "spawnCount": max(84, len(allowed_project_sources) + 8),
            "terminalMarkerSha256": "67" * 32,
            "traceChainSha256": "68" * 32,
            "traceRecordCount": 200,
            "traceSha256": "69" * 32,
            "traceSize": 8192,
        },
        "firmware": {
            "size": len(image),
            "sha256": hashlib.sha256(image).hexdigest(),
            "appSecureVersion": spec["secureVersion"],
        },
        "descriptor": ota_release_common.decode_rlic(contract),
        "descriptorSha256": hashlib.sha256(contract).hexdigest(),
        "productTrustAnchor": {
            **TEST_PRODUCT_TRUST_ANCHOR.record(),
            "descriptorSha256": hashlib.sha256(
                TEST_PRODUCT_TRUST_ANCHOR.descriptor()
            ).hexdigest(),
            "descriptorSize": len(TEST_PRODUCT_TRUST_ANCHOR.descriptor()),
        },
        "generatedInputs": {
            "platformioSha256": hashlib.sha256(TEST_PLATFORMIO).hexdigest(),
            "productTrustAnchorHeaderSha256": hashlib.sha256(
                TEST_TRUST_HEADER
            ).hexdigest(),
            "sdkconfigSha256": hashlib.sha256(TEST_SDKCONFIG).hexdigest(),
        },
        "artifacts": {
            name: {"size": len(value), "sha256": hashlib.sha256(value).hexdigest()}
            for name, value in fixture_artifacts.items()
        },
        "invocation": copy.deepcopy(TEST_BUILD_INVOCATION),
        "memoryBudget": {
            "classification": "static-link-budget-only",
            "productionRuntimeQualification": "external-hardware-blocker",
            "runtimeHighWaterGate": "external-hardware-phase8-required",
            "schema": 1,
            "staticDram": {
                "capacityBytes": 0x1E6A4,
                "endAddress": 0x3FFD8200,
                "headroomBytes": 16384,
                "minimumHeadroomBytes": 16384,
                "origin": 0x3FFBDB5C,
                "paddingBytes": 0,
                "payloadBytes": 0x6088 + 0x14618,
                "payloadSections": {
                    ".dram0.bss": {"address": 0x3FFC3BE8, "size": 0x14618},
                    ".dram0.data": {"address": 0x3FFBDB60, "size": 0x6088},
                    ".noinit": {"address": 0x3FFC3BE8, "size": 0},
                },
                "region": "dram0_0_seg",
                "reservedBytes": 4,
            },
            "staticIram": {
                "capacityBytes": 0x20000,
                "endAddress": 0x40099F98,
                "headroomBytes": 24680,
                "minimumHeadroomBytes": 20480,
                "origin": 0x40080000,
                "paddingBytes": 1,
                "payloadBytes": 0x404 + 0x19B93,
                "payloadSections": {
                    ".iram0.bss": {"address": 0x40099F98, "size": 0},
                    ".iram0.data": {"address": 0x40099F98, "size": 0},
                    ".iram0.text": {"address": 0x40080404, "size": 0x19B93},
                    ".iram0.text_end": {"address": 0x40099F97, "size": 1},
                    ".iram0.vectors": {"address": 0x40080000, "size": 0x404},
                },
                "region": "iram0_0_seg",
                "reservedBytes": 0,
            },
        },
        "roleIsolation": {
            "allowedExactSymbols": allowed_exact_symbols,
            "definedSymbolSetSha256": "76" * 32,
            "forbiddenSymbolPatterns": forbidden_symbols,
            "imageRole": spec["imageRole"],
            "requiredSymbolPatterns": required_symbols,
            "restrictedSymbolPrefixes": restricted_prefixes,
            "schema": 1,
        },
        "source": copy.deepcopy(TEST_BUILD_SOURCE),
        "toolchain": fixture_toolchain,
    }
    return evidence


class Schema3ExecutionEvidencePolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="rangelink-schema3-policy-tests-"
        )
        self.root = Path(self.temporary.name)
        os.chmod(self.root, 0o700)
        self.spec_value = {
            "schema": 2,
            "environment": "rangelink_production",
            "productIdHex": PRODUCT.hex(),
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
            "targetPartition": "ota_1",
        }
        self.spec_path = self.root / "release-spec.json"
        self.spec_path.write_bytes(canonical_json(self.spec_value))
        self.spec, self.spec_sha256 = parse_release_spec(self.spec_path)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _local_evidence(self) -> dict[str, object]:
        evidence = build_evidence(self.spec_value, esp_image())
        local_toolchain = copy.deepcopy(evidence["toolchain"])
        local_toolchain["executionPolicy"] = "owner-cache-prepost-audited"
        local_toolchain["builderImageDigest"] = (
            "not-applicable-local-owner-cache"
        )
        evidence["toolchain"] = local_toolchain
        evidence["buildContext"]["toolchain"] = copy.deepcopy(local_toolchain)
        build_context = canonical_json(evidence["buildContext"])
        evidence["artifacts"]["buildContext"] = {
            "sha256": hashlib.sha256(build_context).hexdigest(),
            "size": len(build_context),
        }
        return evidence

    def _write_evidence(
        self, name: str, evidence: dict[str, object]
    ) -> Path:
        path = self.root / name
        write_private(path, canonical_json(evidence))
        return path

    def test_factory_identity_authority_must_not_reuse_product_ca(self) -> None:
        product_ca_public_key = serialization.load_der_public_key(
            TEST_PRODUCT_TRUST_ANCHOR.spki_der
        )
        self.assertIsInstance(product_ca_public_key, ec.EllipticCurvePublicKey)
        forged = copy.deepcopy(self.spec_value)
        forged["factoryIdentityAuthority"] = (
            factory_identity_authority_from_public_key(
                product_ca_public_key
            ).record()
        )
        forged_path = self.root / "reused-product-ca-spec.json"
        forged_path.write_bytes(canonical_json(forged))
        with self.assertRaisesRegex(OtaReleaseError, "distinct keys"):
            parse_release_spec(forged_path)

    def test_build_evidence_cannot_substitute_factory_identity_authority(self) -> None:
        forged = self._local_evidence()
        forged["factoryIdentityAuthority"] = (
            factory_identity_authority_from_public_key(
                ec.generate_private_key(ec.SECP256R1()).public_key()
            ).record()
        )
        evidence_path = self._write_evidence(
            "substituted-factory-authority-evidence.json", forged
        )
        with self.assertRaisesRegex(OtaReleaseError, "differs from release spec"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                allow_preproduction=True,
            )

    def test_local_schema3_evidence_is_preproduction_only(self) -> None:
        evidence_path = self._write_evidence(
            "local-evidence.json", self._local_evidence()
        )
        parsed = ota_release_common.load_build_evidence(
            evidence_path,
            self.spec,
            self.spec_sha256,
            allow_preproduction=True,
        )
        self.assertEqual(
            parsed.toolchain_execution_policy,
            ota_release_common.TOOLCHAIN_POLICY_LOCAL_AUDIT,
        )
        with self.assertRaisesRegex(
            OtaReleaseError,
            "owner-controlled execution evidence is preproduction-only",
        ):
            ota_release_common.load_build_evidence(
                evidence_path, self.spec, self.spec_sha256
            )
    def test_toolchain_policy_toggle_cannot_promote_local_evidence(self) -> None:
        forged = self._local_evidence()
        forged_toolchain = copy.deepcopy(forged["toolchain"])
        forged_toolchain["executionPolicy"] = "hermetic-readonly-attested"
        forged_toolchain["builderImageDigest"] = "sha256:" + "bc" * 32
        forged["toolchain"] = forged_toolchain
        forged["executionEvidence"]["localEvidencePolicy"] = (
            ota_release_common.TRUSTED_EXECUTION_EVIDENCE_POLICY
        )
        forged["executionEvidence"]["productionSignable"] = True
        forged["buildContext"]["toolchain"] = copy.deepcopy(forged_toolchain)
        build_context = canonical_json(forged["buildContext"])
        forged["artifacts"]["buildContext"] = {
            "sha256": hashlib.sha256(build_context).hexdigest(),
            "size": len(build_context),
        }
        evidence_path = self._write_evidence(
            "toggled-toolchain-evidence.json", forged
        )
        with self.assertRaisesRegex(
            OtaReleaseError,
            "signed authority policy",
        ):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                allow_preproduction=True,
            )

    def test_authenticated_trusted_builder_evidence_is_production_reachable(self) -> None:
        evidence = build_evidence(
            self.spec_value, esp_image(), trusted=True
        )
        evidence_path = self._write_evidence("trusted-evidence.json", evidence)
        authority = ec.generate_private_key(ec.SECP256R1())
        policy_authority = ec.generate_private_key(ec.SECP256R1())
        authority_path = self.root / "builder-authority.pem"
        authority_path.write_bytes(
            authority.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        attestation_path = self.root / "builder-attestation.json"
        attestation_path.write_bytes(
            sign_trusted_builder_attestation(
                evidence_path.read_bytes(), authority, authority.public_key()
            )
        )
        policy_authority_path = self.root / "policy-authority.pem"
        policy_authority_path.write_bytes(
            policy_authority.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        policy_path = self.root / "trusted-builder-policy.json"
        policy_path.write_bytes(
            sign_trusted_builder_authority_policy(
                authority.public_key(),
                str(evidence["toolchain"]["builderImageDigest"]),
                policy_authority,
                policy_authority.public_key(),
            )
        )
        parsed = ota_release_common.load_build_evidence(
            evidence_path,
            self.spec,
            self.spec_sha256,
            trusted_builder_attestation_path=attestation_path,
            trusted_builder_authority_public_key_path=authority_path,
            trusted_builder_authority_policy_path=policy_path,
            trusted_builder_policy_authority_public_key_path=(
                policy_authority_path
            ),
        )
        self.assertEqual(
            parsed.toolchain_execution_policy,
            ota_release_common.TOOLCHAIN_POLICY_HERMETIC,
        )
        self.assertIsNotNone(parsed.trusted_builder_attestation)

    def test_builder_policy_authority_role_cannot_equal_builder_role(self) -> None:
        shared = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaisesRegex(OtaReleaseError, "must use distinct keys"):
            sign_trusted_builder_authority_policy(
                shared.public_key(),
                "sha256:" + "bc" * 32,
                shared,
                shared.public_key(),
            )

    def test_trusted_builder_bit_flip_wrong_key_and_replay_are_rejected(self) -> None:
        evidence = build_evidence(
            self.spec_value, esp_image(), trusted=True
        )
        evidence_path = self._write_evidence("bound-evidence.json", evidence)
        authority = ec.generate_private_key(ec.SECP256R1())
        wrong_authority = ec.generate_private_key(ec.SECP256R1())
        policy_authority = ec.generate_private_key(ec.SECP256R1())
        wrong_policy_authority = ec.generate_private_key(ec.SECP256R1())
        authority_path = self.root / "bound-builder.pem"
        wrong_authority_path = self.root / "wrong-builder.pem"
        for path, key in (
            (authority_path, authority),
            (wrong_authority_path, wrong_authority),
        ):
            path.write_bytes(
                key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
        sidecar = sign_trusted_builder_attestation(
            evidence_path.read_bytes(), authority, authority.public_key()
        )
        sidecar_path = self.root / "bound-builder-attestation.json"
        sidecar_path.write_bytes(sidecar)
        policy_authority_path = self.root / "bound-policy-authority.pem"
        wrong_policy_authority_path = self.root / "wrong-policy-authority.pem"
        for path, key in (
            (policy_authority_path, policy_authority),
            (wrong_policy_authority_path, wrong_policy_authority),
        ):
            path.write_bytes(
                key.public_key().public_bytes(
                    serialization.Encoding.PEM,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
        policy_path = self.root / "bound-builder-policy.json"
        policy = sign_trusted_builder_authority_policy(
            authority.public_key(),
            str(evidence["toolchain"]["builderImageDigest"]),
            policy_authority,
            policy_authority.public_key(),
        )
        policy_path.write_bytes(policy)

        flipped = bytearray(sidecar)
        signature_index = sidecar.index(b'"signatureHex":"') + len(
            b'"signatureHex":"'
        )
        flipped[signature_index] = ord("0") if flipped[signature_index] != ord("0") else ord("1")
        flipped_path = self.root / "flipped-builder-attestation.json"
        flipped_path.write_bytes(bytes(flipped))
        with self.assertRaisesRegex(OtaReleaseError, "signature verification failed"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=flipped_path,
                trusted_builder_authority_public_key_path=authority_path,
                trusted_builder_authority_policy_path=policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

        with self.assertRaisesRegex(OtaReleaseError, "not the independently approved SPKI"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=sidecar_path,
                trusted_builder_authority_public_key_path=wrong_authority_path,
                trusted_builder_authority_policy_path=policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

        unapproved_sidecar_path = self.root / "unapproved-self-consistent.json"
        unapproved_sidecar_path.write_bytes(
            sign_trusted_builder_attestation(
                evidence_path.read_bytes(),
                wrong_authority,
                wrong_authority.public_key(),
            )
        )
        with self.assertRaisesRegex(OtaReleaseError, "not the independently approved SPKI"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=unapproved_sidecar_path,
                trusted_builder_authority_public_key_path=wrong_authority_path,
                trusted_builder_authority_policy_path=policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

        with self.assertRaisesRegex(OtaReleaseError, "policy signer or signature policy"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=sidecar_path,
                trusted_builder_authority_public_key_path=authority_path,
                trusted_builder_authority_policy_path=policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    wrong_policy_authority_path
                ),
            )

        flipped_policy = bytearray(policy)
        policy_signature_index = policy.index(b'"signatureHex":"') + len(
            b'"signatureHex":"'
        )
        flipped_policy[policy_signature_index] = (
            ord("0")
            if flipped_policy[policy_signature_index] != ord("0")
            else ord("1")
        )
        flipped_policy_path = self.root / "flipped-builder-policy.json"
        flipped_policy_path.write_bytes(bytes(flipped_policy))
        with self.assertRaisesRegex(OtaReleaseError, "policy signature verification failed"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=sidecar_path,
                trusted_builder_authority_public_key_path=authority_path,
                trusted_builder_authority_policy_path=flipped_policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

        wrong_image_policy_path = self.root / "wrong-image-builder-policy.json"
        wrong_image_policy_path.write_bytes(
            sign_trusted_builder_authority_policy(
                authority.public_key(),
                "sha256:" + "00" * 32,
                policy_authority,
                policy_authority.public_key(),
            )
        )
        with self.assertRaisesRegex(OtaReleaseError, "image is not approved"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=sidecar_path,
                trusted_builder_authority_public_key_path=authority_path,
                trusted_builder_authority_policy_path=wrong_image_policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

        wrong_product_policy = json.loads(policy)
        wrong_product_policy["tbs"]["productIdHex"] = "00" * 16
        wrong_product_tbs = canonical_json(wrong_product_policy["tbs"])
        wrong_product_der = policy_authority.sign(
            ota_release_common.TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN
            + b"\x00"
            + wrong_product_tbs,
            ec.ECDSA(hashes.SHA256()),
        )
        wrong_product_r, wrong_product_s = ota_release_common.decode_dss_signature(
            wrong_product_der
        )
        if wrong_product_s > P256_ORDER // 2:
            wrong_product_s = P256_ORDER - wrong_product_s
        wrong_product_policy["signatureHex"] = (
            wrong_product_r.to_bytes(32, "big")
            + wrong_product_s.to_bytes(32, "big")
        ).hex()
        wrong_product_policy_path = self.root / "wrong-product-builder-policy.json"
        wrong_product_policy_path.write_bytes(canonical_json(wrong_product_policy))
        with self.assertRaisesRegex(OtaReleaseError, "policy TBS is invalid"):
            ota_release_common.load_build_evidence(
                evidence_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=sidecar_path,
                trusted_builder_authority_public_key_path=authority_path,
                trusted_builder_authority_policy_path=wrong_product_policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

        replayed = copy.deepcopy(evidence)
        replayed["invocation"]["nonce"] = "ab" * 32
        replayed["buildContext"]["invocation"] = copy.deepcopy(
            replayed["invocation"]
        )
        replayed_context = canonical_json(replayed["buildContext"])
        replayed["artifacts"]["buildContext"] = {
            "sha256": hashlib.sha256(replayed_context).hexdigest(),
            "size": len(replayed_context),
        }
        replayed_path = self._write_evidence("replayed-evidence.json", replayed)
        with self.assertRaisesRegex(OtaReleaseError, "does not bind the exact build"):
            ota_release_common.load_build_evidence(
                replayed_path,
                self.spec,
                self.spec_sha256,
                trusted_builder_attestation_path=sidecar_path,
                trusted_builder_authority_public_key_path=authority_path,
                trusted_builder_authority_policy_path=policy_path,
                trusted_builder_policy_authority_public_key_path=(
                    policy_authority_path
                ),
            )

    def test_flash_plan_and_legacy_layout_are_fail_closed(self) -> None:
        baseline = self._local_evidence()
        baseline_path = self._write_evidence(
            "exact-flash-plan.json", baseline
        )
        ota_release_common.load_build_evidence(
            baseline_path,
            self.spec,
            self.spec_sha256,
            allow_preproduction=True,
        )

        cases: list[tuple[str, dict[str, object]]] = []
        forged = copy.deepcopy(baseline)
        forged["executionEvidence"]["flashPlan"][0]["offset"] = "0x2000"
        cases.append(("offset", forged))

        forged = copy.deepcopy(baseline)
        forged["executionEvidence"]["flashPlan"][2]["image"][
            "sha256"
        ] = "01" * 32
        cases.append(("boot-app0-digest", forged))

        forged = copy.deepcopy(baseline)
        forged["executionEvidence"]["flashPlan"][3]["image"]["size"] = True
        cases.append(("firmware-size-bool", forged))

        forged = copy.deepcopy(baseline)
        forged["artifacts"]["bootloader"]["sha256"] = "02" * 32
        cases.append(("artifact-cross-binding", forged))

        forged = copy.deepcopy(baseline)
        forged["executionEvidence"]["extra"] = 1
        cases.append(("execution-extra-key", forged))

        forged = copy.deepcopy(baseline)
        forged["schema"] = 2
        forged["compileGraph"] = {"schema": 1}
        forged["artifacts"]["idedata"] = {
            "sha256": hashlib.sha256(b"{}\n").hexdigest(),
            "size": 3,
        }
        del forged["executionEvidence"]
        cases.append(("legacy-schema-two", forged))

        for name, forged in cases:
            with self.subTest(case=name):
                evidence_path = self._write_evidence(
                    f"forged-{name}.json", forged
                )
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        evidence_path,
                        self.spec,
                        self.spec_sha256,
                        allow_preproduction=True,
                    )


class OtaReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        global _DEFAULT_TRUSTED_BUILDER_ATTESTATION
        global _DEFAULT_TRUSTED_BUILDER_AUTHORITY
        global _DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY
        cls.temporary = tempfile.TemporaryDirectory(prefix="rangelink-ota-tests-")
        cls.root = Path(cls.temporary.name)
        os.chmod(cls.root, 0o700)
        cls.espsecure = locate_tool("espsecure")

        cls.secure_private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        cls.ota_private = ec.generate_private_key(ec.SECP256R1())
        cls.builder_private = ec.generate_private_key(ec.SECP256R1())
        cls.secure_private_path = cls.root / "secure-private.pem"
        cls.secure_public_path = cls.root / "secure-public.pem"
        cls.ota_private_path = cls.root / "ota-private.pem"
        cls.ota_public_path = cls.root / "ota-public.pem"
        cls.builder_public_path = cls.root / "trusted-builder-public.pem"
        cls.secure_password_path = cls.root / "secure-password"
        cls.ota_password_path = cls.root / "ota-password"
        write_private(
            cls.secure_private_path,
            cls.secure_private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(PASSWORD),
            ),
        )
        write_private(
            cls.ota_private_path,
            cls.ota_private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(PASSWORD),
            ),
        )
        write_private(cls.secure_password_path, PASSWORD + b"\n")
        write_private(cls.ota_password_path, PASSWORD + b"\n")
        cls.secure_public_path.write_bytes(
            cls.secure_private.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        cls.ota_public_path.write_bytes(
            cls.ota_private.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        cls.builder_public_path.write_bytes(
            cls.builder_private.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        cls.spec_value = {
            "schema": 2,
            "environment": "rangelink_production",
            "productIdHex": PRODUCT.hex(),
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
            "targetPartition": "ota_1",
        }
        cls.spec_path = cls.root / "release-spec.json"
        cls.spec_path.write_bytes(canonical_json(cls.spec_value))
        cls.unsigned_path = cls.root / "firmware.bin"
        cls.unsigned_path.write_bytes(esp_image())
        cls.build_evidence_value = build_evidence(
            cls.spec_value, cls.unsigned_path.read_bytes(), trusted=True
        )
        cls.build_evidence_path = cls.root / "production-build-contract.json"
        cls.build_evidence_path.write_bytes(canonical_json(cls.build_evidence_value))
        cls.builder_attestation_path = (
            cls.root / ota_release_common.TRUSTED_BUILDER_ATTESTATION_FILE
        )
        cls.builder_attestation_path.write_bytes(
            sign_trusted_builder_attestation(
                cls.build_evidence_path.read_bytes(),
                cls.builder_private,
                cls.builder_private.public_key(),
            )
        )

        cls.builder_policy_path = (
            cls.root / ota_release_common.TRUSTED_BUILDER_AUTHORITY_POLICY_FILE
        )
        cls.builder_policy_path.write_bytes(
            sign_trusted_builder_authority_policy(
                cls.builder_private.public_key(),
                str(cls.build_evidence_value["toolchain"]["builderImageDigest"]),
                cls.ota_private,
                cls.ota_private.public_key(),
            )
        )
        _DEFAULT_TRUSTED_BUILDER_ATTESTATION = cls.builder_attestation_path
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY = cls.builder_public_path
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY = cls.builder_policy_path
        parsed_spec, spec_digest = ota_release_common.parse_release_spec(cls.spec_path)
        parsed_evidence = ota_release_common.load_build_evidence(
            cls.build_evidence_path,
            parsed_spec,
            spec_digest,
            trusted_builder_attestation_path=cls.builder_attestation_path,
            trusted_builder_authority_public_key_path=cls.builder_public_path,
            trusted_builder_authority_policy_path=cls.builder_policy_path,
            trusted_builder_policy_authority_public_key_path=cls.ota_public_path,
        )
        cls.signed_fixture_path = cls.root / "external-sbv2-fixture.bin"
        ota_release_common.sign_sbv2_image(
            cls.unsigned_path,
            cls.signed_fixture_path,
            parsed_spec,
            parsed_evidence,
            cls.secure_private,
            cls.secure_private.public_key(),
            cls.espsecure,
        )
        signed_info = ota_release_common.inspect_signed_image(
            cls.signed_fixture_path,
            parsed_spec,
            cls.secure_private.public_key(),
            cls.espsecure,
        )
        manifest_tbs = ota_release_common.encode_manifest_tbs(parsed_spec, signed_info)
        assert parsed_evidence.trusted_builder_attestation is not None
        assert parsed_evidence.trusted_builder_authority_policy is not None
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
        cls.manifest_signature_path = cls.root / "external-manifest-signature.bin"
        cls.release_attestation_signature_path = (
            cls.root / "external-release-attestation-signature.bin"
        )
        write_private(
            cls.manifest_signature_path,
            sign_manifest_tbs(
                manifest_tbs, cls.ota_private, cls.ota_private.public_key()
            ),
        )
        write_private(
            cls.release_attestation_signature_path,
            sign_release_attestation(
                attestation_tbs, cls.ota_private, cls.ota_private.public_key()
            ),
        )
        cls.bundle = create_release_bundle(
            release_spec_path=cls.spec_path,
            build_evidence_path=cls.build_evidence_path,
            output_path=cls.root / "bundle",
            secure_boot_public_path=cls.secure_public_path,
            ota_public_path=cls.ota_public_path,
            espsecure=cls.espsecure,
            signed_image_path=cls.signed_fixture_path,
            manifest_signature_path=cls.manifest_signature_path,
            release_attestation_signature_path=cls.release_attestation_signature_path,
        )

    def test_release_spec_schema_tracks_exact_role_contracts(self) -> None:
        schema_path = (
            SCRIPT_DIR.parent
            / "contracts"
            / "ota-release-spec-v2.schema.json"
        )
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["required"]), set(ota_release_common.SPEC_KEYS))
        branches = schema["allOf"][0]["oneOf"]
        observed: dict[int, dict[str, object]] = {}
        for branch in branches:
            properties = branch["properties"]
            role = properties["imageRole"]["const"]
            observed[role] = {
                "readerAbi": properties["readerAbi"]["const"],
                "writerSchema": properties["writerSchema"]["const"],
                "readableSchemaMask": properties["readableSchemaMask"]["const"],
                "journalAbi": properties["journalAbi"]["const"],
                "authorityAbi": properties["authorityAbi"]["const"],
                "featureMask": properties["featureMask"]["const"],
                "environments": {properties["environment"]["const"]},
            }
        self.assertEqual(observed, ota_release_common.ROLE_CONTRACTS)

    @classmethod
    def tearDownClass(cls) -> None:
        global _DEFAULT_TRUSTED_BUILDER_ATTESTATION
        global _DEFAULT_TRUSTED_BUILDER_AUTHORITY
        global _DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY
        _DEFAULT_TRUSTED_BUILDER_ATTESTATION = None
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY = None
        _DEFAULT_TRUSTED_BUILDER_AUTHORITY_POLICY = None
        cls.temporary.cleanup()

    def copy_bundle(self, name: str) -> Path:
        target = self.root / name
        shutil.copytree(self.bundle, target)
        os.chmod(target, 0o700)
        for path in target.iterdir():
            os.chmod(path, 0o600)
        return target

    def create_ota0_factory_fixture(
        self, name: str, *, image_role: int = 1
    ) -> tuple[Path, Path, Path]:
        spec_value = dict(self.spec_value)
        spec_value["targetPartition"] = "ota_0"
        unsigned_value = self.unsigned_path.read_bytes()
        signed_fixture = self.signed_fixture_path
        if image_role == 2:
            spec_value.update(
                {
                    "environment": "rangelink_production_rescue",
                    "imageRole": 2,
                    "readableSchemaMask": 0x38,
                }
            )
            unsigned_value = esp_image(
                contract=descriptor(role=2, readable=0x38)
            )
        spec_path = self.root / f"{name}-spec.json"
        spec_path.write_bytes(canonical_json(spec_value))
        evidence_value = build_evidence(
            spec_value,
            unsigned_value,
            descriptor(role=2, readable=0x38) if image_role == 2 else None,
            trusted=True,
        )
        evidence_path = self.root / f"{name}-evidence.json"
        evidence_path.write_bytes(canonical_json(evidence_value))
        builder_attestation_path = self.root / f"{name}-builder-attestation.json"
        builder_attestation_path.write_bytes(
            sign_trusted_builder_attestation(
                evidence_path.read_bytes(),
                self.builder_private,
                self.builder_private.public_key(),
            )
        )
        spec, spec_digest = ota_release_common.parse_release_spec(spec_path)
        evidence = ota_release_common.load_build_evidence(
            evidence_path,
            spec,
            spec_digest,
            trusted_builder_attestation_path=builder_attestation_path,
            trusted_builder_authority_public_key_path=self.builder_public_path,
            trusted_builder_authority_policy_path=self.builder_policy_path,
            trusted_builder_policy_authority_public_key_path=self.ota_public_path,
        )
        if image_role == 2:
            unsigned_path = self.root / f"{name}-unsigned.bin"
            signed_fixture = self.root / f"{name}-signed.sbv2.bin"
            write_private(unsigned_path, unsigned_value)
            ota_release_common.sign_sbv2_image(
                unsigned_path,
                signed_fixture,
                spec,
                evidence,
                self.secure_private,
                self.secure_private.public_key(),
                self.espsecure,
            )
        signed_info = ota_release_common.inspect_signed_image(
            signed_fixture,
            spec,
            self.secure_private.public_key(),
            self.espsecure,
        )
        manifest_tbs = ota_release_common.encode_manifest_tbs(spec, signed_info)
        assert evidence.trusted_builder_attestation is not None
        assert evidence.trusted_builder_authority_policy is not None
        attestation_tbs = ota_release_common._release_attestation_tbs(
            build_evidence_sha256=evidence.sha256,
            trusted_builder_attestation_sha256=(
                evidence.trusted_builder_attestation.sha256
            ),
            trusted_builder_authority_public_key_spki_sha256=(
                evidence.trusted_builder_attestation
                .authority_public_key_spki_sha256
            ),
            trusted_builder_authority_policy_sha256=(
                evidence.trusted_builder_authority_policy.sha256
            ),
            image_sha256=signed_info.sha256,
            manifest_tbs_sha256=hashlib.sha256(manifest_tbs).hexdigest(),
            release_spec_sha256=spec_digest,
        )
        manifest_signature = self.root / f"{name}-manifest.sig"
        attestation_signature = self.root / f"{name}-attestation.sig"
        write_private(
            manifest_signature,
            sign_manifest_tbs(
                manifest_tbs, self.ota_private, self.ota_private.public_key()
            ),
        )
        write_private(
            attestation_signature,
            sign_release_attestation(
                attestation_tbs, self.ota_private, self.ota_private.public_key()
            ),
        )
        bundle = create_release_bundle(
            release_spec_path=spec_path,
            build_evidence_path=evidence_path,
            output_path=self.root / f"{name}-release",
            secure_boot_public_path=self.secure_public_path,
            ota_public_path=self.ota_public_path,
            espsecure=self.espsecure,
            signed_image_path=signed_fixture,
            manifest_signature_path=manifest_signature,
            release_attestation_signature_path=attestation_signature,
            trusted_builder_attestation_path=builder_attestation_path,
            trusted_builder_authority_public_key_path=self.builder_public_path,
            trusted_builder_authority_policy_path=self.builder_policy_path,
        )
        build_output = self.root / f"{name}-build"
        build_output.mkdir(mode=0o700)
        outputs = {
            "boot_app0.bin": TEST_BUILD_ARTIFACTS["bootApp0"],
            "bootloader.bin": TEST_BUILD_ARTIFACTS["bootloader"],
            "bootloader.elf": TEST_BUILD_ARTIFACTS["bootloaderElf"],
            "bootloader.map": TEST_BUILD_ARTIFACTS["bootloaderMap"],
            "build-context.json": canonical_json(evidence_value["buildContext"]),
            "build.ninja": TEST_BUILD_ARTIFACTS["buildNinja"],
            "compile_commands.json": TEST_BUILD_ARTIFACTS["compileCommands"],
            "firmware.bin": unsigned_value,
            "firmware.elf": TEST_BUILD_ARTIFACTS["elf"],
            "firmware.map": TEST_BUILD_ARTIFACTS["map"],
            "generated-platformio.ini": TEST_PLATFORMIO,
            "generated-product-trust-anchor.h": TEST_TRUST_HEADER,
            "generated-sdkconfig": TEST_SDKCONFIG,
            "partitions.bin": TEST_BUILD_ARTIFACTS["partitions"],
            "production-build-contract.json": canonical_json(evidence_value),
            "resolved-toolchain-manifest.json": TEST_TOOLCHAIN_MANIFEST,
            "source-input-manifest.json": TEST_SOURCE_MANIFEST,
        }
        self.assertEqual(set(outputs), BUILD_OUTPUT_FILES)
        for output_name, value in outputs.items():
            write_private(build_output / output_name, value)
        signed_bootloader = self.root / f"{name}-bootloader.sbv2.bin"
        write_private(
            signed_bootloader,
            signed_sbv2_blob(
                TEST_BUILD_ARTIFACTS["bootloader"], self.secure_private
            ),
        )
        return bundle, build_output, signed_bootloader

    def assert_rejected(self, bundle: Path, **overrides: object) -> None:
        secure_key = overrides.get("secure", self.secure_public_path)
        ota_key = overrides.get("ota", self.ota_public_path)
        with self.assertRaises((OtaReleaseError, RuntimeError)):
            validate_release_directory(
                bundle, Path(secure_key), Path(ota_key), self.espsecure
            )

    def assert_signed_image_rejected(self, image: bytes, name: str) -> None:
        source = self.root / f"{name}.sbv2.bin"
        source.write_bytes(image)
        output = self.root / f"{name}.tbs.bin"
        with self.assertRaises(OtaReleaseError):
            create_manifest_tbs_request(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                signed_image_path=source,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                output_path=output,
                espsecure=self.espsecure,
            )
        self.assertFalse(output.exists())
        bundle_output = self.root / f"{name}-bundle"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=bundle_output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                signed_image_path=source,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(bundle_output.exists())

    def test_external_paired_signatures_package_and_validate(self) -> None:
        with self.assertRaisesRegex(
            OtaReleaseError,
            "trusted-builder authority public key is required",
        ):
            _REAL_VALIDATE_RELEASE_DIRECTORY(
                self.bundle,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )
        record = validate_release_directory(
            self.bundle, self.secure_public_path, self.ota_public_path, self.espsecure
        )
        image = (self.bundle / "image.sbv2.bin").read_bytes()
        manifest = (self.bundle / "manifest-v2.bin").read_bytes()
        self.assertEqual(len(image) % 4096, 0)
        self.assertEqual(len(manifest), 192)
        self.assertEqual(record["image"]["sha256"], hashlib.sha256(image).hexdigest())
        self.assertEqual(manifest[8:24], b"\x00" * 16)
        self.assertEqual(manifest[24:40], PRODUCT)
        self.assertEqual(struct.unpack_from(">Q", manifest, 40)[0], 9)
        self.assertEqual(struct.unpack_from(">I", manifest, 48)[0], 3)
        self.assertEqual(manifest[52:55], bytes((1, 1, 1)))
        self.assertEqual(struct.unpack_from(">I", manifest, 56)[0], 0x430000)
        self.assertEqual(struct.unpack_from(">I", manifest, 60)[0], 0x400000)
        self.assertEqual(struct.unpack_from(">I", manifest, 64)[0], len(image))
        self.assertEqual(manifest[72:104], hashlib.sha256(image).digest())
        self.assertEqual(manifest[120:128], b"\x00" * 8)
        signature_base = len(image) - 4096
        self.assertEqual(
            record["image"]["secureBootEfuseKeyDigestSha256"],
            hashlib.sha256(image[signature_base + 36 : signature_base + 812]).hexdigest(),
        )
        self.assertEqual(
            record["releasePolicy"],
            {
                "efuseFloorMutationAuthorized": False,
                "runtimeConfirmationMayMutateEfuseFloor": True,
                "secureVersionRelation": "equal",
                "sourceSecureVersion": 3,
            },
        )
        evidence = (self.bundle / "production-build-contract.json").read_bytes()
        self.assertEqual(evidence, canonical_json(self.build_evidence_value))
        self.assertEqual(
            record["buildEvidence"],
            {
                "file": "production-build-contract.json",
                "sha256": hashlib.sha256(evidence).hexdigest(),
            },
        )
        self.assertEqual(record["schema"], 4)

    def test_factory_binding_consumes_exact_release_build_and_external_bootloader(self) -> None:
        bundle, build_output, signed_bootloader = self.create_ota0_factory_fixture(
            "factory-positive"
        )
        with self.assertRaises(FactoryDryRunError):
            _REAL_VALIDATE_APPROVED_FACTORY_RELEASE(
                bundle,
                build_output,
                signed_bootloader,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )
        approved = validate_approved_factory_release(
            bundle,
            build_output,
            signed_bootloader,
            self.secure_public_path,
            self.ota_public_path,
            self.espsecure,
        )
        validate_factory_release_build_binding(
            approved,
            {
                "approvedRelease": approved.binding,
                "factoryReleaseBindingSha256": factory_release_binding_sha256(
                    approved.binding
                ),
                "minimumSecureVersion": 3,
                "productCaSha256": approved.spec.product_trust_anchor.certificate_sha256,
                "productCaSpkiSha256": approved.spec.product_trust_anchor.spki_sha256,
                "productTrustAnchorEvidenceSha256": (
                    approved.spec.product_trust_anchor.evidence_sha256
                ),
                "releaseSpecSha256": approved.binding["releaseSpecSha256"],
                "softwareVersion": "9",
            },
        )
        self.assertEqual(approved.binding["targetPartition"], "ota_0")
        self.assertEqual(approved.binding["secureVersion"], 3)
        self.assertEqual(
            approved.binding["signedBootloaderSha256"],
            hashlib.sha256(signed_bootloader.read_bytes()).hexdigest(),
        )

        original = (build_output / "boot_app0.bin").read_bytes()
        write_private(build_output / "boot_app0.bin", original + b"tamper")
        with self.assertRaises(FactoryDryRunError):
            validate_approved_factory_release(
                bundle,
                build_output,
                signed_bootloader,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )

    def test_factory_binding_rejects_slot_version_and_bootloader_mix(self) -> None:
        with self.assertRaises(FactoryDryRunError):
            validate_approved_factory_release(
                self.bundle,
                self.root / "unused-build-output",
                self.root / "unused-signed-bootloader",
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )

        bundle, build_output, signed_bootloader = self.create_ota0_factory_fixture(
            "factory-negative"
        )
        wrong_signed_bootloader = self.root / "wrong-bootloader.sbv2.bin"
        write_private(
            wrong_signed_bootloader,
            signed_sbv2_blob(b"wrong approved bootloader", self.secure_private),
        )
        with self.assertRaises(FactoryDryRunError):
            validate_approved_factory_release(
                bundle,
                build_output,
                wrong_signed_bootloader,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )
        approved = validate_approved_factory_release(
            bundle,
            build_output,
            signed_bootloader,
            self.secure_public_path,
            self.ota_public_path,
            self.espsecure,
        )
        with self.assertRaises(FactoryDryRunError):
            validate_factory_release_build_binding(
                approved,
                {"softwareVersion": "9", "minimumSecureVersion": 3.0},
            )

    def test_factory_binding_rejects_role2_rescue_as_compatibility_app(self) -> None:
        bundle, build_output, signed_bootloader = self.create_ota0_factory_fixture(
            "factory-role2-rejected", image_role=2
        )
        with self.assertRaisesRegex(
            FactoryDryRunError, "requires an approved Role1"
        ):
            validate_approved_factory_release(
                bundle,
                build_output,
                signed_bootloader,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )

    def test_production_bundle_rejects_local_private_key_signing(self) -> None:
        output = self.root / "forbidden-local-production-bundle"
        with self.assertRaisesRegex(
            OtaReleaseError, "never accepts local private keys"
        ):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_validator_cli_blocks_preproduction_evidence(self) -> None:
        completed = subprocess.run(
            [
                sys.executable,
                str(SCRIPT_DIR / "validate_ota_release.py"),
                "--bundle",
                str(self.bundle),
                "--secure-boot-public-key",
                str(self.secure_public_path),
                "--ota-public-key",
                str(self.ota_public_path),
                "--espsecure",
                str(self.espsecure),
            ],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertNotEqual(completed.returncode, 0, completed.stdout)
        self.assertIn(
            "--trusted-builder-authority-public-key",
            completed.stderr,
        )

    def test_manifest_tbs_is_byte_compatible_with_cpp_codec(self) -> None:
        build = self.root / "manifest-v2-oracle"
        firmware = SCRIPT_DIR.parent
        pkg_config = subprocess.run(
            ["pkg-config", "--cflags", "--libs", "openssl"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(pkg_config.returncode, 0, pkg_config.stderr)
        command = [
            os.environ.get("CXX", "c++"),
            "-std=c++17",
            "-O1",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-Wno-deprecated-declarations",
            f"-I{firmware / 'lib/rangelink_production/src'}",
            f"-I{firmware / 'lib/rangelink_core/src'}",
            f"-I{firmware.parent / 'protocol/generated/cpp'}",
            str(SCRIPT_DIR / "tests/manifest_v2_oracle.cpp"),
            str(firmware / "lib/rangelink_production/src/signed_ota.cpp"),
            str(firmware / "lib/rangelink_production/src/crypto_provider.cpp"),
            *shlex.split(pkg_config.stdout),
            "-o",
            str(build),
        ]
        compiled = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(compiled.returncode, 0, compiled.stderr.decode("utf-8", "replace"))
        oracle = subprocess.run([str(build)], capture_output=True, check=False)
        self.assertEqual(oracle.returncode, 0, oracle.stderr.decode("utf-8", "replace"))
        expected = bytearray(128)
        expected[:4] = b"RLO2"
        struct.pack_into(">H", expected, 4, 2)
        struct.pack_into(">H", expected, 6, 192)
        expected[24:40] = PRODUCT
        struct.pack_into(">Q", expected, 40, 9)
        struct.pack_into(">I", expected, 48, 3)
        expected[52:55] = bytes((1, 1, 1))
        struct.pack_into(">I", expected, 56, 0x430000)
        struct.pack_into(">I", expected, 60, 0x400000)
        struct.pack_into(">I", expected, 64, 8192)
        struct.pack_into(">I", expected, 68, 8192)
        expected[72:104] = bytes(range(32))
        struct.pack_into(">H", expected, 104, 5)
        struct.pack_into(">H", expected, 106, 4)
        struct.pack_into(">I", expected, 108, 0x18)
        struct.pack_into(">H", expected, 112, 1)
        struct.pack_into(">H", expected, 114, 1)
        self.assertEqual(oracle.stdout, bytes(expected))

    def test_python_signature_is_accepted_by_cpp_authorizer(self) -> None:
        build = self.root / "manifest-v2-verify-oracle"
        firmware = SCRIPT_DIR.parent
        pkg_config = subprocess.run(
            ["pkg-config", "--cflags", "--libs", "openssl"],
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(pkg_config.returncode, 0, pkg_config.stderr)
        command = [
            os.environ.get("CXX", "c++"),
            "-std=c++17",
            "-O1",
            "-Wall",
            "-Wextra",
            "-Wpedantic",
            "-Werror",
            "-Wno-deprecated-declarations",
            f"-I{firmware / 'lib/rangelink_production/src'}",
            f"-I{firmware / 'lib/rangelink_core/src'}",
            f"-I{firmware.parent / 'protocol/generated/cpp'}",
            str(SCRIPT_DIR / "tests/manifest_v2_verify_oracle.cpp"),
            str(firmware / "lib/rangelink_production/src/signed_ota.cpp"),
            str(firmware / "lib/rangelink_production/src/crypto_provider.cpp"),
            *shlex.split(pkg_config.stdout),
            "-o",
            str(build),
        ]
        compiled = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(compiled.returncode, 0, compiled.stderr.decode("utf-8", "replace"))
        point = self.ota_private.public_key().public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        point_path = self.root / "ota-public-point.bin"
        point_path.write_bytes(point)
        verified = subprocess.run(
            [str(build), str(self.bundle / "manifest-v2.bin"), str(point_path)],
            capture_output=True,
            check=False,
        )
        self.assertEqual(verified.returncode, 0, verified.stderr.decode("utf-8", "replace"))

    def test_external_two_stage_manifest_signature(self) -> None:
        with self.assertRaisesRegex(
            OtaReleaseError,
            "signed authority policy",
        ):
            _REAL_CREATE_MANIFEST_TBS_REQUEST(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                signed_image_path=self.bundle / "image.sbv2.bin",
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                output_path=self.root / "blocked-production-request.bin",
                espsecure=self.espsecure,
            )
        request = create_manifest_tbs_request(
            release_spec_path=self.spec_path,
            build_evidence_path=self.build_evidence_path,
            signed_image_path=self.bundle / "image.sbv2.bin",
            secure_boot_public_path=self.secure_public_path,
            ota_public_path=self.ota_public_path,
            output_path=self.root / "external-request.bin",
            espsecure=self.espsecure,
        )
        self.assertEqual(
            {path.name for path in request.iterdir()},
            {
                "manifest-v2.tbs.bin",
                "release-attestation.tbs.json",
                ota_release_common.BUILD_EVIDENCE_FILE,
                ota_release_common.TRUSTED_BUILDER_ATTESTATION_FILE,
                ota_release_common.TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
            },
        )
        manifest_request = request / "manifest-v2.tbs.bin"
        attestation_request = request / "release-attestation.tbs.json"
        self.assertEqual(
            manifest_request.read_bytes(),
            (self.bundle / "manifest-v2.bin").read_bytes()[:128],
        )
        signature = sign_manifest_tbs(
            manifest_request.read_bytes(), self.ota_private, self.ota_private.public_key()
        )
        attestation_signature = sign_release_attestation(
            attestation_request.read_bytes(),
            self.ota_private,
            self.ota_private.public_key(),
        )
        signature_path = self.root / "external-signature.bin"
        signature_path.write_bytes(signature)
        attestation_signature_path = self.root / "external-attestation-signature.bin"
        attestation_signature_path.write_bytes(attestation_signature)
        external_bundle = create_release_bundle(
            release_spec_path=self.spec_path,
            build_evidence_path=self.build_evidence_path,
            output_path=self.root / "external-bundle",
            secure_boot_public_path=self.secure_public_path,
            ota_public_path=self.ota_public_path,
            espsecure=self.espsecure,
            signed_image_path=self.bundle / "image.sbv2.bin",
            manifest_signature_path=signature_path,
            release_attestation_signature_path=attestation_signature_path,
        )
        validate_release_directory(
            external_bundle,
            self.secure_public_path,
            self.ota_public_path,
            self.espsecure,
        )

    def test_dirty_evidence_cannot_emit_a_production_signing_request(self) -> None:
        dirty = copy.deepcopy(self.build_evidence_value)
        dirty["buildRootPolicy"] = "working-tree-evidence"
        dirty_path = self.root / "dirty-build-evidence.json"
        write_private(dirty_path, canonical_json(dirty))
        for allow in (False, True):
            output = self.root / f"dirty-request-{allow}"
            with self.assertRaises(OtaReleaseError):
                create_manifest_tbs_request(
                    release_spec_path=self.spec_path,
                    build_evidence_path=dirty_path,
                    signed_image_path=self.bundle / "image.sbv2.bin",
                    secure_boot_public_path=self.secure_public_path,
                    ota_public_path=self.ota_public_path,
                    output_path=output,
                    espsecure=self.espsecure,
                    allow_preproduction_evidence=allow,
                )
            self.assertFalse(output.exists())

    def test_owner_cache_toolchain_evidence_is_never_production_signable(self) -> None:
        local = copy.deepcopy(self.build_evidence_value)
        local["toolchain"]["executionPolicy"] = "owner-cache-prepost-audited"
        local["toolchain"]["builderImageDigest"] = (
            "not-applicable-local-owner-cache"
        )
        local["executionEvidence"]["localEvidencePolicy"] = (
            "owner-controlled-preproduction-nonsignable"
        )
        local["executionEvidence"]["productionSignable"] = False
        local["buildContext"]["toolchain"] = copy.deepcopy(local["toolchain"])
        local_context = canonical_json(local["buildContext"])
        local["artifacts"]["buildContext"] = {
            "sha256": hashlib.sha256(local_context).hexdigest(),
            "size": len(local_context),
        }
        local_path = self.root / "local-toolchain-evidence.json"
        write_private(local_path, canonical_json(local))
        output = self.root / "local-toolchain-request"
        with self.assertRaisesRegex(
            OtaReleaseError,
            "owner-controlled execution evidence is preproduction-only",
        ):
            _REAL_CREATE_MANIFEST_TBS_REQUEST(
                release_spec_path=self.spec_path,
                build_evidence_path=local_path,
                signed_image_path=self.bundle / "image.sbv2.bin",
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                output_path=output,
                espsecure=self.espsecure,
            )
        self.assertFalse(output.exists())

    def test_existing_production_signature_cannot_be_repackaged_with_forged_evidence(self) -> None:
        bundle = self.copy_bundle("forged-clean-sidecar")
        forged = copy.deepcopy(self.build_evidence_value)
        forged["source"]["inputManifestSha256"] = "fe" * 32
        forged_bytes = canonical_json(forged)
        (bundle / "production-build-contract.json").write_bytes(forged_bytes)
        os.chmod(bundle / "production-build-contract.json", 0o600)
        release = json.loads((bundle / "release.json").read_bytes())
        release["buildEvidence"]["sha256"] = hashlib.sha256(forged_bytes).hexdigest()
        (bundle / "release.json").write_bytes(canonical_json(release))
        os.chmod(bundle / "release.json", 0o600)
        self.assert_rejected(bundle)

    def test_build_evidence_is_mandatory_for_request_and_package(self) -> None:
        request = self.root / "missing-evidence-request.bin"
        with self.assertRaises(OtaReleaseError):
            create_manifest_tbs_request(
                release_spec_path=self.spec_path,
                build_evidence_path=None,
                signed_image_path=self.bundle / "image.sbv2.bin",
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                output_path=request,
                espsecure=self.espsecure,
            )
        self.assertFalse(request.exists())

        output = self.root / "missing-evidence-bundle"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=None,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_build_evidence_from_image_a_cannot_package_image_b(self) -> None:
        image_b = self.root / "firmware-b.bin"
        image_b.write_bytes(esp_image(marker=1))
        parsed_spec, spec_digest = parse_release_spec(self.spec_path)
        evidence_b_value = build_evidence(self.spec_value, image_b.read_bytes())
        evidence_b_path = self.root / "firmware-b-evidence.json"
        evidence_b_path.write_bytes(canonical_json(evidence_b_value))
        evidence_b = ota_release_common.load_build_evidence(
            evidence_b_path,
            parsed_spec,
            spec_digest,
            allow_preproduction=True,
        )
        signed_image_b = self.root / "firmware-b.sbv2.bin"
        ota_release_common.sign_sbv2_image(
            image_b,
            signed_image_b,
            parsed_spec,
            evidence_b,
            self.secure_private,
            self.secure_private.public_key(),
            self.espsecure,
        )
        output = self.root / "mixed-build-evidence-output"
        with self.assertRaisesRegex(
            OtaReleaseError,
            "production build evidence does not match the exact unsigned image",
        ):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                signed_image_path=signed_image_b,
                manifest_signature_path=self.manifest_signature_path,
                release_attestation_signature_path=(
                    self.release_attestation_signature_path
                ),
            )
        self.assertFalse(output.exists())

    def test_consumer_accepts_canonical_synthetic_schema_fixture(self) -> None:
        output = self.root / "synthetic-build-evidence-output"
        with self.assertRaisesRegex(
            OtaReleaseError,
            "signed authority policy",
        ):
            _REAL_CREATE_RELEASE_BUNDLE(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                signed_image_path=self.signed_fixture_path,
                manifest_signature_path=self.manifest_signature_path,
                release_attestation_signature_path=(
                    self.release_attestation_signature_path
                ),
            )
        self.assertFalse(output.exists())
        bundle = create_release_bundle(
            release_spec_path=self.spec_path,
            build_evidence_path=self.build_evidence_path,
            output_path=output,
            secure_boot_public_path=self.secure_public_path,
            ota_public_path=self.ota_public_path,
            espsecure=self.espsecure,
            signed_image_path=self.signed_fixture_path,
            manifest_signature_path=self.manifest_signature_path,
            release_attestation_signature_path=self.release_attestation_signature_path,
        )
        record = validate_release_directory(
            bundle, self.secure_public_path, self.ota_public_path, self.espsecure
        )
        self.assertEqual(
            record["buildEvidence"]["sha256"],
            hashlib.sha256(self.build_evidence_path.read_bytes()).hexdigest(),
        )

    def test_build_evidence_bool_and_equal_float_types_are_rejected(self) -> None:
        parsed_spec, spec_digest = parse_release_spec(self.spec_path)
        cases: list[tuple[str, tuple[str, ...], object]] = [
            ("schema-bool", ("schema",), True),
            (
                "firmware-size-float",
                ("firmware", "size"),
                float(len(self.unsigned_path.read_bytes())),
            ),
            ("descriptor-version-float", ("descriptor", "softwareVersion"), 9.0),
            ("elf-size-bool", ("artifacts", "elf", "size"), True),
        ]
        for name, path, replacement in cases:
            with self.subTest(case=name):
                forged = copy.deepcopy(self.build_evidence_value)
                cursor: dict[str, object] = forged
                for component in path[:-1]:
                    child = cursor[component]
                    assert isinstance(child, dict)
                    cursor = child
                cursor[path[-1]] = replacement
                evidence_path = self.root / f"forged-evidence-{name}.json"
                evidence_path.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        evidence_path,
                        parsed_spec,
                        spec_digest,
                        allow_preproduction=True,
                    )

    def test_role_isolation_evidence_policy_tamper_is_rejected(self) -> None:
        parsed_spec, digest = ota_release_common.parse_release_spec(self.spec_path)
        mutations = (
            ("requiredSymbolPatterns", ["app_main"]),
            ("forbiddenSymbolPatterns", []),
            ("allowedExactSymbols", []),
            ("restrictedSymbolPrefixes", []),
        )
        for index, (field, replacement) in enumerate(mutations):
            with self.subTest(field=field):
                forged = copy.deepcopy(self.build_evidence_value)
                forged["roleIsolation"][field] = replacement
                path = self.root / f"forged-role-policy-{index}.json"
                path.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        path,
                        parsed_spec,
                        digest,
                        allow_preproduction=True,
                    )

    def test_build_memory_budget_accepts_only_pinned_role2_alignment(self) -> None:
        parsed_spec, digest = parse_release_spec(self.spec_path)
        evidence = copy.deepcopy(self.build_evidence_value)
        dram = evidence["memoryBudget"]["staticDram"]
        dram.update(
            {
                "endAddress": 0x3FFCE3F0,
                "headroomBytes": 0xDE10,
                "paddingBytes": 4,
                "payloadBytes": 0x59A4 + 0xAEE8,
                "payloadSections": {
                    ".dram0.bss": {
                        "address": 0x3FFC3508,
                        "size": 0xAEE8,
                    },
                    ".dram0.data": {
                        "address": 0x3FFBDB60,
                        "size": 0x59A4,
                    },
                    ".noinit": {"address": 0x3FFC3504, "size": 0},
                },
            }
        )
        path = self.root / "role2-memory-budget.json"
        path.write_bytes(canonical_json(evidence))
        attestation_path = self.root / "role2-memory-budget-attestation.json"
        attestation_path.write_bytes(
            sign_trusted_builder_attestation(
                path.read_bytes(),
                self.builder_private,
                self.builder_private.public_key(),
            )
        )
        parsed = ota_release_common.load_build_evidence(
            path,
            parsed_spec,
            digest,
            trusted_builder_attestation_path=attestation_path,
            trusted_builder_authority_public_key_path=self.builder_public_path,
            trusted_builder_authority_policy_path=self.builder_policy_path,
            trusted_builder_policy_authority_public_key_path=self.ota_public_path,
        )
        self.assertEqual(parsed.memory_budget["staticDram"]["paddingBytes"], 4)

        mutations = (
            ("overlap", 0x3FFC3500),
            ("unexplained-gap", 0x3FFC350C),
        )
        for index, (name, address) in enumerate(mutations):
            with self.subTest(name=name):
                forged = copy.deepcopy(evidence)
                forged["memoryBudget"]["staticDram"]["payloadSections"][
                    ".dram0.bss"
                ]["address"] = address
                forged_path = self.root / f"forged-memory-layout-{index}.json"
                forged_path.write_bytes(canonical_json(forged))
                with self.assertRaisesRegex(OtaReleaseError, "ordering"):
                    ota_release_common.load_build_evidence(
                        forged_path,
                        parsed_spec,
                        digest,
                        allow_preproduction=True,
                    )

        forged = copy.deepcopy(evidence)
        forged["memoryBudget"]["staticDram"]["payloadSections"][
            ".dram0.bss"
        ]["size"] -= 8
        forged_path = self.root / "forged-memory-endpoint.json"
        forged_path.write_bytes(canonical_json(forged))
        with self.assertRaisesRegex(OtaReleaseError, "endpoint"):
            ota_release_common.load_build_evidence(
                forged_path,
                parsed_spec,
                digest,
                allow_preproduction=True,
            )

    def test_execution_evidence_and_flash_plan_reject_tamper(self) -> None:
        parsed_spec, digest = parse_release_spec(self.spec_path)
        cases: list[tuple[str, dict[str, object]]] = []

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["flashPlan"][0]["offset"] = "0x2000"
        cases.append(("wrong-offset", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["flashPlan"][1]["image"][
            "name"
        ] = "partition-table.bin"
        cases.append(("wrong-image-name", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["flashPlan"][2]["image"][
            "sha256"
        ] = "01" * 32
        cases.append(("wrong-boot-app0-digest", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["flashPlan"][3]["image"]["size"] = True
        cases.append(("firmware-size-bool", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["artifacts"]["bootloader"]["sha256"] = "02" * 32
        cases.append(("artifact-plan-mismatch", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["productionSignable"] = True
        cases.append(("wrong-local-policy", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "executedWorkspaceTranslationUnitSetSha256"
        ] = "invalid"
        cases.append(("executed-tu-digest", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "productionLibraryTranslationUnitSetSha256"
        ] = "ab" * 32
        cases.append(("well-formed-wrong-production-tu-digest", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "productionLibraryTranslationUnitCount"
        ] += 1
        cases.append(("wrong-production-tu-count", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "projectOwnedTranslationUnitSetSha256"
        ] = "ac" * 32
        cases.append(("well-formed-wrong-project-tu-digest", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["projectOwnedTranslationUnitCount"] -= 1
        cases.append(("wrong-project-tu-count", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "forbiddenRoleTranslationUnitCount"
        ] = 0
        cases.append(("empty-forbidden-tu-authority", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "requiredRoleTranslationUnitCount"
        ] = forged["executionEvidence"]["executedWorkspaceTranslationUnitCount"] + 1
        cases.append(("required-tu-count-exceeds-executed", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "executedWorkspaceTranslationUnitCount"
        ] = forged["executionEvidence"]["spawnCount"] + 1
        cases.append(("executed-tu-count-exceeds-spawn", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "requiredRoleTranslationUnitSetSha256"
        ] = "aa" * 32
        cases.append(("well-formed-wrong-required-tu-digest", forged))

        role2_required, role2_forbidden = (
            ota_release_common.role_compiled_translation_unit_authority(2)
        )
        role2_allowed = (
            ota_release_common.role_compiled_translation_unit_allowlist(2)
        )
        role2_project_allowed = (
            ota_release_common.role_project_owned_translation_unit_allowlist(2)
        )
        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"].update(
            {
                "requiredRoleTranslationUnitCount": len(role2_required),
                "requiredRoleTranslationUnitSetSha256": (
                    ota_release_common.role_compiled_translation_unit_set_sha256(
                        role2_required
                    )
                ),
                "forbiddenRoleTranslationUnitCount": len(role2_forbidden),
                "forbiddenRoleTranslationUnitSetSha256": (
                    ota_release_common.role_compiled_translation_unit_set_sha256(
                        role2_forbidden
                    )
                ),
                "productionLibraryTranslationUnitCount": len(role2_allowed),
                "productionLibraryTranslationUnitSetSha256": (
                    ota_release_common.role_compiled_translation_unit_set_sha256(
                        role2_allowed
                    )
                ),
                "projectOwnedTranslationUnitCount": len(role2_project_allowed),
                "projectOwnedTranslationUnitSetSha256": (
                    ota_release_common.role_compiled_translation_unit_set_sha256(
                        role2_project_allowed
                    )
                ),
            }
        )
        cases.append(("role2-tu-authority-in-role1-evidence", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"][
            "requiredRoleTranslationUnitSetSha256"
        ] = forged["executionEvidence"][
            "forbiddenRoleTranslationUnitSetSha256"
        ]
        cases.append(("overlapping-role-tu-authority-digest", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["extra"] = 1
        cases.append(("extra-key", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["schema"] = 2
        forged["compileGraph"] = {"schema": 1}
        del forged["executionEvidence"]
        cases.append(("legacy-schema-two", forged))

        for index, (name, forged) in enumerate(cases):
            with self.subTest(name=name):
                path = self.root / f"forged-execution-evidence-{index}.json"
                path.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        path,
                        parsed_spec,
                        digest,
                        allow_preproduction=True,
                    )

    def test_embedded_build_context_and_execution_types_reject_tamper(self) -> None:
        parsed_spec, digest = parse_release_spec(self.spec_path)

        def rebind_context(forged: dict[str, object]) -> None:
            encoded = canonical_json(forged["buildContext"])
            forged["artifacts"]["buildContext"] = {
                "sha256": hashlib.sha256(encoded).hexdigest(),
                "size": len(encoded),
            }

        cases: list[tuple[str, dict[str, object]]] = []

        forged = copy.deepcopy(self.build_evidence_value)
        forged["buildContext"]["source"]["dirtyTreeSha256"] = "04" * 32
        rebind_context(forged)
        cases.append(("context-top-level-mismatch", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["buildContext"]["buildRoot"]["inode"] = True
        rebind_context(forged)
        cases.append(("context-bool", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["buildContext"]["buildWorkspace"]["device"] = 1.0
        rebind_context(forged)
        cases.append(("context-equal-float", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["buildContext"]["extra"] = 1
        rebind_context(forged)
        cases.append(("context-extra-key", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["schema"] = True
        cases.append(("execution-schema-bool", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["traceSize"] = 8192.0
        cases.append(("trace-size-equal-float", forged))

        forged = copy.deepcopy(self.build_evidence_value)
        forged["executionEvidence"]["phaseRecordCount"] = 10_001
        cases.append(("phase-record-bound", forged))

        for index, (name, forged) in enumerate(cases):
            with self.subTest(name=name):
                path = self.root / f"forged-context-execution-{index}.json"
                path.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        path,
                        parsed_spec,
                        digest,
                        allow_preproduction=True,
                    )

    def test_role2_evidence_requires_active_normal_service_deny_policy(self) -> None:
        role2_spec = copy.deepcopy(self.spec_value)
        role2_spec.update(
            {
                "environment": "rangelink_production_rescue",
                "imageRole": 2,
                "readableSchemaMask": 0x38,
                "targetPartition": "ota_0",
            }
        )
        role2_contract = descriptor(role=2, readable=0x38)
        role2_image = esp_image(contract=role2_contract)
        evidence_value = build_evidence(role2_spec, role2_image, role2_contract)
        spec_path = self.root / "role2-policy-spec.json"
        evidence_path = self.root / "role2-policy-evidence.json"
        spec_path.write_bytes(canonical_json(role2_spec))
        evidence_path.write_bytes(canonical_json(evidence_value))
        parsed_spec, digest = ota_release_common.parse_release_spec(spec_path)
        ota_release_common.load_build_evidence(
            evidence_path,
            parsed_spec,
            digest,
            allow_preproduction=True,
        )
        evidence_value["roleIsolation"]["forbiddenSymbolPatterns"] = []
        evidence_path.write_bytes(canonical_json(evidence_value))
        with self.assertRaises(OtaReleaseError):
            ota_release_common.load_build_evidence(
                evidence_path,
                parsed_spec,
                digest,
                allow_preproduction=True,
            )

    def test_role3_release_and_isolation_policy_are_exact(self) -> None:
        role3_spec = copy.deepcopy(self.spec_value)
        role3_spec.update(
            {
                "environment": "rangelink_production_v5",
                "imageRole": 3,
                "writerSchema": 5,
                "readableSchemaMask": 0x30,
                "targetPartition": "ota_0",
            }
        )
        role3_contract = descriptor(role=3, writer=5, readable=0x30)
        role3_image = esp_image(contract=role3_contract)
        evidence_value = build_evidence(
            role3_spec, role3_image, role3_contract
        )
        spec_path = self.root / "role3-policy-spec.json"
        evidence_path = self.root / "role3-policy-evidence.json"
        spec_path.write_bytes(canonical_json(role3_spec))
        evidence_path.write_bytes(canonical_json(evidence_value))

        parsed_spec, digest = ota_release_common.parse_release_spec(spec_path)
        self.assertEqual(parsed_spec.image_role, 3)
        self.assertEqual(parsed_spec.environment, "rangelink_production_v5")
        self.assertEqual(parsed_spec.writer_schema, 5)
        ota_release_common.load_build_evidence(
            evidence_path,
            parsed_spec,
            digest,
            allow_preproduction=True,
        )

        for field, replacement in (
            ("requiredSymbolPatterns", ["app_main"]),
            ("forbiddenSymbolPatterns", []),
        ):
            with self.subTest(policy=field):
                forged = copy.deepcopy(evidence_value)
                forged["roleIsolation"][field] = replacement
                evidence_path.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        evidence_path,
                        parsed_spec,
                        digest,
                        allow_preproduction=True,
                    )

        for field, replacement in (
            ("writerSchema", 4),
            ("environment", "rangelink_production_rescue"),
            ("readableSchemaMask", 0x38),
        ):
            with self.subTest(spec=field):
                forged_spec = copy.deepcopy(role3_spec)
                forged_spec[field] = replacement
                spec_path.write_bytes(canonical_json(forged_spec))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.parse_release_spec(spec_path)

    def test_build_evidence_version_fields_reject_absolute_host_paths(self) -> None:
        spec, digest = ota_release_common.parse_release_spec(self.spec_path)
        for name, value in (
            ("unix", "/Users/alice/.platformio/penv/bin/pio"),
            ("windows", r"C:\\Users\\alice\\.platformio\\penv\\pio.exe"),
        ):
            with self.subTest(case=name):
                forged = copy.deepcopy(self.build_evidence_value)
                forged["toolchain"]["platformioVersion"] = value
                evidence_path = self.root / f"host-path-evidence-{name}.json"
                evidence_path.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.load_build_evidence(
                        evidence_path,
                        spec,
                        digest,
                        allow_preproduction=True,
                    )

    def test_bundle_missing_build_evidence_is_rejected(self) -> None:
        bundle = self.copy_bundle("missing-build-evidence")
        (bundle / "production-build-contract.json").unlink()
        self.assert_rejected(bundle)

    def test_tampered_signed_image_is_rejected(self) -> None:
        bundle = self.copy_bundle("tampered-image")
        image_path = bundle / "image.sbv2.bin"
        value = bytearray(image_path.read_bytes())
        value[100] ^= 1
        image_path.write_bytes(value)
        self.assert_rejected(bundle)

    def test_manifest_reserved_byte_is_rejected(self) -> None:
        bundle = self.copy_bundle("reserved-manifest")
        manifest = bytearray((bundle / "manifest-v2.bin").read_bytes())
        manifest[120] = 1
        (bundle / "manifest-v2.bin").write_bytes(manifest)
        (bundle / "manifest-v2.tbs.bin").write_bytes(manifest[:128])
        self.assert_rejected(bundle)

    def test_release_json_bool_and_equal_float_types_are_rejected(self) -> None:
        cases: list[tuple[str, tuple[str, ...], object]] = [
            ("schema-bool", ("schema",), True),
            ("partition-slot-float", ("targetPartition", "slot"), 1.0),
            ("image-size-float", ("image", "size"), 8192.0),
            ("manifest-schema-float", ("manifest", "schema"), 2.0),
        ]
        for name, path, replacement in cases:
            with self.subTest(case=name):
                bundle = self.copy_bundle(f"release-json-type-{name}")
                release_path = bundle / "release.json"
                record = json.loads(release_path.read_bytes())
                cursor: dict[str, object] = record
                for component in path[:-1]:
                    child = cursor[component]
                    assert isinstance(child, dict)
                    cursor = child
                cursor[path[-1]] = replacement
                release_path.write_bytes(canonical_json(record))
                self.assert_rejected(bundle)

    def test_release_spec_bool_and_equal_float_types_are_rejected(self) -> None:
        cases = {
            "schema-bool": ("schema", True),
            "software-version-float": ("softwareVersion", 9.0),
            "secure-version-bool": ("secureVersion", True),
        }
        for name, (field, replacement) in cases.items():
            with self.subTest(case=name):
                forged = dict(self.spec_value)
                forged[field] = replacement
                spec = self.root / f"forged-spec-{name}.json"
                spec.write_bytes(canonical_json(forged))
                with self.assertRaises(OtaReleaseError):
                    ota_release_common.parse_release_spec(spec)

    def test_high_s_signature_is_rejected(self) -> None:
        bundle = self.copy_bundle("high-s")
        path = bundle / "manifest-v2.bin"
        manifest = bytearray(path.read_bytes())
        s = int.from_bytes(manifest[160:192], "big")
        manifest[160:192] = (P256_ORDER - s).to_bytes(32, "big")
        path.write_bytes(manifest)
        self.assert_rejected(bundle)

    def test_wrong_secure_boot_key_is_rejected(self) -> None:
        other = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        path = self.root / "wrong-secure-public.pem"
        path.write_bytes(
            other.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.assert_rejected(self.bundle, secure=path)

    def test_sbv2_embedded_rsa_primitives_are_bound_to_approved_key(self) -> None:
        original = (self.bundle / "image.sbv2.bin").read_bytes()
        block_base = len(original) - 4096
        fields = {
            "modulus": 36,
            "exponent": 420,
            "montgomery_rr": 424,
            "montgomery_m": 808,
        }
        for name, field_offset in fields.items():
            with self.subTest(field=name):
                changed = bytearray(original)
                changed[block_base + field_offset] ^= 1
                struct.pack_into(
                    "<I",
                    changed,
                    block_base + 1196,
                    zlib.crc32(changed[block_base : block_base + 1196]) & 0xFFFFFFFF,
                )
                self.assert_signed_image_rejected(bytes(changed), f"mutated-{name}")

    def test_sbv2_reserved_and_signature_sector_padding_are_canonical(self) -> None:
        original = (self.bundle / "image.sbv2.bin").read_bytes()
        block_base = len(original) - 4096
        mutations = {
            "header-reserved": (2, 1, True),
            "block-reserved-padding": (1200, 1, False),
            "signature-sector-padding": (1216, 0, False),
        }
        for name, (offset, replacement, covered_by_crc) in mutations.items():
            with self.subTest(field=name):
                changed = bytearray(original)
                changed[block_base + offset] = replacement
                if covered_by_crc:
                    struct.pack_into(
                        "<I",
                        changed,
                        block_base + 1196,
                        zlib.crc32(changed[block_base : block_base + 1196])
                        & 0xFFFFFFFF,
                    )
                self.assert_signed_image_rejected(bytes(changed), f"mutated-{name}")

    def test_sbv2_signature_info_digest_is_enforced_as_oracle(self) -> None:
        actual_runner = ota_release_common.run_espsecure

        def wrong_signature_info(
            tool: Path, command: str, arguments: list[str]
        ) -> str:
            output = actual_runner(tool, command, arguments)
            if command == "signature-info-v2":
                return "Public key digest for block 0: " + "00 " * 31 + "00\n"
            return output

        request = self.root / "wrong-signature-info.tbs.bin"
        with mock.patch(
            "ota_release_common.run_espsecure", side_effect=wrong_signature_info
        ):
            with self.assertRaises(OtaReleaseError):
                create_manifest_tbs_request(
                    release_spec_path=self.spec_path,
                    build_evidence_path=self.build_evidence_path,
                    signed_image_path=self.bundle / "image.sbv2.bin",
                    secure_boot_public_path=self.secure_public_path,
                    ota_public_path=self.ota_public_path,
                    output_path=request,
                    espsecure=self.espsecure,
                )
        self.assertFalse(request.exists())

    def test_wrong_ota_key_is_rejected(self) -> None:
        other = ec.generate_private_key(ec.SECP256R1())
        path = self.root / "wrong-ota-public.pem"
        path.write_bytes(
            other.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        self.assert_rejected(self.bundle, ota=path)

    def test_signed_image_cannot_be_signed_again(self) -> None:
        output = self.root / "wrong-order-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.bundle / "image.sbv2.bin",
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_extra_signed_padding_sector_is_rejected(self) -> None:
        padded = self.root / "extra-padding-unsigned.bin"
        unsigned = self.unsigned_path.read_bytes()
        padded.write_bytes(unsigned + b"\xff" * (8192 - len(unsigned)))
        temporary_key = self.root / "test-only-plaintext-secure-key.pem"
        write_private(
            temporary_key,
            self.secure_private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        signed = self.root / "extra-padding-signed.bin"
        run_espsecure(
            self.espsecure,
            "sign-data",
            [
                "--version",
                "2",
                "--keyfile",
                str(temporary_key),
                "--output",
                str(signed),
                str(padded),
            ],
        )
        output = self.root / "extra-padding-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                signed_image_path=signed,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_descriptor_build_contract_mismatch_is_atomic(self) -> None:
        changed = dict(self.spec_value)
        changed["softwareVersion"] = 10
        spec = self.root / "mismatched-spec.json"
        spec.write_bytes(canonical_json(changed))
        output = self.root / "mismatch-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=spec,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_duplicate_valid_rlic_is_rejected_atomically(self) -> None:
        source = self.root / "duplicate-rlic.bin"
        source.write_bytes(esp_image(second_contract=descriptor()))
        output = self.root / "duplicate-rlic-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=source,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_app_secure_version_mismatch_is_rejected(self) -> None:
        source = self.root / "bad-app-version.bin"
        source.write_bytes(esp_image(secure_version=2, contract=descriptor(secure_version=3)))
        output = self.root / "bad-app-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=source,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_rescue_secure_version_must_equal_policy_source(self) -> None:
        rescue = dict(self.spec_value)
        rescue.update(
            {
                "environment": "rangelink_production_rescue",
                "imageRole": 2,
                "readableSchemaMask": 0x38,
                "sourceSecureVersion": 3,
                "secureVersion": 4,
            }
        )
        spec = self.root / "bad-rescue-secure-version.json"
        spec.write_bytes(canonical_json(rescue))
        output = self.root / "bad-rescue-policy-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=spec,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_phase2_floor_advance_requires_typed_authorization(self) -> None:
        changed = dict(self.spec_value)
        changed["sourceSecureVersion"] = 2
        changed["secureVersion"] = 3
        spec = self.root / "unauthorized-floor-advance.json"
        spec.write_bytes(canonical_json(changed))
        output = self.root / "unauthorized-floor-advance-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=spec,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_source_secure_version_zero_is_rejected(self) -> None:
        changed = dict(self.spec_value)
        changed["sourceSecureVersion"] = 0
        spec = self.root / "zero-source-secure-version.json"
        spec.write_bytes(canonical_json(changed))
        output = self.root / "zero-source-secure-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=spec,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_secure_version_must_not_regress_from_policy_source(self) -> None:
        changed = dict(self.spec_value)
        changed["sourceSecureVersion"] = 4
        changed["secureVersion"] = 3
        spec = self.root / "regressed-secure-version.json"
        spec.write_bytes(canonical_json(changed))
        output = self.root / "regressed-secure-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=spec,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=self.unsigned_path,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_external_signature_over_unsigned_order_is_rejected(self) -> None:
        wrong_tbs = bytearray((self.bundle / "manifest-v2.tbs.bin").read_bytes())
        struct.pack_into(">I", wrong_tbs, 64, len(self.unsigned_path.read_bytes()))
        wrong_signature = sign_manifest_tbs(
            bytes(wrong_tbs), self.ota_private, self.ota_private.public_key()
        )
        signature_path = self.root / "wrong-order-signature.bin"
        signature_path.write_bytes(wrong_signature)
        output = self.root / "wrong-external-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                signed_image_path=self.bundle / "image.sbv2.bin",
                manifest_signature_path=signature_path,
            )
        self.assertFalse(output.exists())

    def test_extra_bundle_file_is_rejected(self) -> None:
        bundle = self.copy_bundle("extra-file")
        (bundle / "unexpected").write_bytes(b"x")
        os.chmod(bundle / "unexpected", 0o600)
        self.assert_rejected(bundle)

    def test_legacy_outer_bundle_schema_two_is_rejected(self) -> None:
        bundle = self.copy_bundle("legacy-outer-schema-two")
        release_path = bundle / "release.json"
        release = json.loads(release_path.read_bytes())
        release["schema"] = 2
        release["format"] = "rangelink-ota-release-v2"
        release_path.write_bytes(canonical_json(release))
        with self.assertRaisesRegex(
            OtaReleaseError, "schema, format, or artifact scope"
        ):
            validate_release_directory(
                bundle,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )

    def test_valid_rotated_builder_policy_cannot_replace_hsm_bound_policy(self) -> None:
        bundle = self.copy_bundle("rotated-builder-policy-replay")
        rotated_policy = sign_trusted_builder_authority_policy(
            self.builder_private.public_key(),
            str(self.build_evidence_value["toolchain"]["builderImageDigest"]),
            self.ota_private,
            self.ota_private.public_key(),
            policy_generation=2,
        )
        (bundle / ota_release_common.TRUSTED_BUILDER_AUTHORITY_POLICY_FILE).write_bytes(
            rotated_policy
        )
        with self.assertRaisesRegex(
            OtaReleaseError, "release attestation does not bind"
        ):
            validate_release_directory(
                bundle,
                self.secure_public_path,
                self.ota_public_path,
                self.espsecure,
            )

    def test_symlink_image_input_is_rejected_without_output(self) -> None:
        link = self.root / "unsigned-link.bin"
        link.symlink_to(self.unsigned_path)
        output = self.root / "symlink-output"
        with self.assertRaises(OtaReleaseError):
            create_release_bundle(
                release_spec_path=self.spec_path,
                build_evidence_path=self.build_evidence_path,
                output_path=output,
                secure_boot_public_path=self.secure_public_path,
                ota_public_path=self.ota_public_path,
                espsecure=self.espsecure,
                unsigned_image_path=link,
                secure_boot_private_path=self.secure_private_path,
                secure_boot_password_path=self.secure_password_path,
                ota_private_path=self.ota_private_path,
                ota_password_path=self.ota_password_path,
            )
        self.assertFalse(output.exists())

    def test_group_or_world_writable_integrity_inputs_are_rejected(self) -> None:
        cases: list[tuple[str, str]] = [
            ("release-spec", "release_spec_path"),
            ("build-evidence", "build_evidence_path"),
            ("unsigned-image", "unsigned_image_path"),
            ("secure-public-key", "secure_boot_public_path"),
            ("ota-public-key", "ota_public_path"),
        ]
        originals = {
            "release_spec_path": self.spec_path,
            "build_evidence_path": self.build_evidence_path,
            "unsigned_image_path": self.unsigned_path,
            "secure_boot_public_path": self.secure_public_path,
            "ota_public_path": self.ota_public_path,
        }
        for name, argument in cases:
            with self.subTest(input=name):
                unsafe = self.root / f"writable-{name}"
                unsafe.write_bytes(originals[argument].read_bytes())
                os.chmod(unsafe, 0o666)
                output = self.root / f"writable-{name}-output"
                arguments = {
                    "release_spec_path": self.spec_path,
                    "build_evidence_path": self.build_evidence_path,
                    "output_path": output,
                    "secure_boot_public_path": self.secure_public_path,
                    "ota_public_path": self.ota_public_path,
                    "espsecure": self.espsecure,
                    "unsigned_image_path": self.unsigned_path,
                    "secure_boot_private_path": self.secure_private_path,
                    "secure_boot_password_path": self.secure_password_path,
                    "ota_private_path": self.ota_private_path,
                    "ota_password_path": self.ota_password_path,
                }
                arguments[argument] = unsafe
                with self.assertRaises(OtaReleaseError):
                    create_release_bundle(**arguments)
                self.assertFalse(output.exists())

    def test_atomic_publication_never_replaces_a_racing_destination(self) -> None:
        actual_rename = ota_release_common._rename_noreplace
        request_output = self.root / "racing-request.bin"

        def inject_file(source: Path, destination: Path) -> None:
            destination.write_bytes(b"concurrent-owner")
            actual_rename(source, destination)

        with mock.patch(
            "ota_release_common._rename_noreplace", side_effect=inject_file
        ):
            with self.assertRaises(OtaReleaseError):
                ota_release_common.atomic_write_output(request_output, b"new-value")
        self.assertEqual(request_output.read_bytes(), b"concurrent-owner")
        self.assertEqual(list(self.root.glob(f".{request_output.name}.tmp-*")), [])

        bundle_output = self.root / "racing-bundle"
        injected_inode: list[int] = []

        def inject_directory(source: Path, destination: Path) -> None:
            destination.mkdir(mode=0o700)
            injected_inode.append(destination.stat().st_ino)
            actual_rename(source, destination)

        with mock.patch(
            "ota_release_common._rename_noreplace", side_effect=inject_directory
        ):
            with self.assertRaises(OtaReleaseError):
                create_release_bundle(
                    release_spec_path=self.spec_path,
                    build_evidence_path=self.build_evidence_path,
                    output_path=bundle_output,
                    secure_boot_public_path=self.secure_public_path,
                    ota_public_path=self.ota_public_path,
                    espsecure=self.espsecure,
                    signed_image_path=self.signed_fixture_path,
                    manifest_signature_path=self.manifest_signature_path,
                    release_attestation_signature_path=(
                        self.release_attestation_signature_path
                    ),
                )
        self.assertEqual(len(injected_inode), 1)
        self.assertTrue(bundle_output.is_dir())
        self.assertEqual(bundle_output.stat().st_ino, injected_inode[0])
        self.assertEqual(list(bundle_output.iterdir()), [])
        self.assertEqual(list(self.root.glob(f".{bundle_output.name}.tmp-*")), [])

    def test_local_sign_uses_verified_private_snapshot_across_source_swap(self) -> None:
        source = self.root / "swap-source.bin"
        original = esp_image()
        source.write_bytes(original)
        replacement = esp_image(contract=descriptor(software_version=10))
        replacement_path = self.root / "swap-replacement.bin"
        replacement_path.write_bytes(replacement)
        staging = self.root / "swap-resistant-staging"
        staging.mkdir(mode=0o700)
        output = staging / "signed.bin"
        parsed_spec, spec_digest = ota_release_common.parse_release_spec(self.spec_path)
        parsed_evidence = ota_release_common.load_build_evidence(
            self.build_evidence_path,
            parsed_spec,
            spec_digest,
            trusted_builder_attestation_path=self.builder_attestation_path,
            trusted_builder_authority_public_key_path=self.builder_public_path,
            trusted_builder_authority_policy_path=self.builder_policy_path,
            trusted_builder_policy_authority_public_key_path=self.ota_public_path,
        )
        actual_snapshot = ota_release_common._snapshot_integrity_file
        snapshots: list[Path] = []

        def swap_after_snapshot(
            source_path: Path,
            destination: Path,
            label: str,
            *,
            maximum: int,
        ) -> bytes:
            value = actual_snapshot(
                source_path, destination, label, maximum=maximum
            )
            if source_path == source:
                snapshots.append(destination)
                os.replace(replacement_path, source)
            return value

        with mock.patch(
            "ota_release_common._snapshot_integrity_file",
            side_effect=swap_after_snapshot,
        ):
            ota_release_common.sign_sbv2_image(
                source,
                output,
                parsed_spec,
                parsed_evidence,
                self.secure_private,
                self.secure_private.public_key(),
                self.espsecure,
            )

        self.assertEqual(len(snapshots), 1)
        self.assertNotEqual(snapshots[0], source)
        self.assertEqual(snapshots[0].name, ".unsigned-image.snapshot.bin")
        inspected = ota_release_common.inspect_signed_image(
            output,
            parsed_spec,
            self.secure_private.public_key(),
            self.espsecure,
        )
        self.assertEqual(
            inspected.unsigned_logical_sha256, hashlib.sha256(original).hexdigest()
        )

    def test_interrupted_local_sign_never_stages_plaintext_private_key(self) -> None:
        class SigningInterrupted(KeyboardInterrupt):
            pass

        commands: list[str] = []
        staged_names: list[str] = []
        private_markers: list[str] = []

        def inspect_then_interrupt(
            tool: Path, command: str, arguments: list[str]
        ) -> str:
            del tool
            commands.append(command)
            if command == "verify-signature":
                staging = Path(arguments[-1]).parent
                for candidate in staging.rglob("*"):
                    if not candidate.is_file():
                        continue
                    staged_names.append(candidate.name)
                    value = candidate.read_bytes()
                    if any(
                        marker in value for marker in _PEM_PRIVATE_KEY_MARKERS
                    ):
                        private_markers.append(candidate.name)
                raise SigningInterrupted("simulated termination after in-process signing")
            return ""

        staging = self.root / "interrupted-local-sign-staging"
        staging.mkdir(mode=0o700)
        output = staging / "signed.bin"
        parsed_spec, spec_digest = ota_release_common.parse_release_spec(self.spec_path)
        parsed_evidence = ota_release_common.load_build_evidence(
            self.build_evidence_path,
            parsed_spec,
            spec_digest,
            trusted_builder_attestation_path=self.builder_attestation_path,
            trusted_builder_authority_public_key_path=self.builder_public_path,
            trusted_builder_authority_policy_path=self.builder_policy_path,
            trusted_builder_policy_authority_public_key_path=self.ota_public_path,
        )
        with mock.patch(
            "ota_release_common.run_espsecure", side_effect=inspect_then_interrupt
        ):
            with self.assertRaises(SigningInterrupted):
                ota_release_common.sign_sbv2_image(
                    self.unsigned_path,
                    output,
                    parsed_spec,
                    parsed_evidence,
                    self.secure_private,
                    self.secure_private.public_key(),
                    self.espsecure,
                )
        self.assertEqual(commands, ["verify-signature"])
        self.assertNotIn("sign-data", commands)
        self.assertNotIn(".secure-boot-key.pem", staged_names)
        self.assertEqual(private_markers, [])
        self.assertFalse(output.exists())
        self.assertEqual(list(staging.iterdir()), [])

    def test_private_key_must_be_encrypted(self) -> None:
        plaintext = self.root / "plaintext-ota-key.pem"
        write_private(
            plaintext,
            self.ota_private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        )
        with self.assertRaises(OtaReleaseError):
            ota_release_common.load_private_key(
                plaintext,
                self.ota_password_path,
                "OTA rehearsal",
            )


if __name__ == "__main__":
    unittest.main()
