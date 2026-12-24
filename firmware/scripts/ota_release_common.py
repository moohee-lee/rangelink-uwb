#!/usr/bin/env python3
"""Fail-closed RangeLink production OTA release artifact helpers.

This module deliberately owns only the offline product artifact.  Board-local
source-image and protected-state bindings are derived later by firmware and are
never accepted as release-package inputs.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import struct
import sys
import tempfile
import zlib
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)

from factory_dry_run_common import (
    FactoryDryRunError,
    REPOSITORY_DIR,
    factory_lifecycle_policy,
    locate_tool,
    run_espsecure,
)
from product_trust_anchor import (
    FactoryIdentityAuthority,
    ProductTrustAnchor,
    ProductTrustAnchorError,
    factory_identity_authority_from_record,
    find_exact_product_trust_anchor_descriptor,
    generated_product_trust_anchor_header,
    product_trust_anchor_from_record,
)


RELEASE_SPEC_SCHEMA = 2
RELEASE_BUNDLE_SCHEMA = 4
RELEASE_FORMAT = "rangelink-ota-release-v4"
BUILD_EVIDENCE_SCHEMA = 4
BUILD_EVIDENCE_FILE = "production-build-contract.json"
BUILD_EVIDENCE_PRODUCER = "rangelink-production-build-contract-v4"
BUILD_CONTEXT_SCHEMA = 2
BUILD_CONTEXT_KEYS = frozenset(
    {
        "buildRoot",
        "buildWorkspace",
        "buildRootPolicy",
        "invocation",
        "producerVersion",
        "schema",
        "source",
        "sourceSnapshot",
        "toolchain",
    }
)
BUILD_ROOT_POLICY_CLEAN = "clean-git"
BUILD_ROOT_POLICY_WORKING_TREE = "working-tree-evidence"
BUILD_ROOT_POLICIES = frozenset(
    {BUILD_ROOT_POLICY_CLEAN, BUILD_ROOT_POLICY_WORKING_TREE}
)
TOOLCHAIN_POLICY_LOCAL_AUDIT = "owner-cache-prepost-audited"
TOOLCHAIN_POLICY_HERMETIC = "hermetic-readonly-attested"
TOOLCHAIN_LOCAL_BUILDER_IMAGE = "not-applicable-local-owner-cache"
TRUSTED_EXECUTION_EVIDENCE_POLICY = (
    "external-hermetic-builder-attestation-required"
)
TOOLCHAIN_POLICIES = frozenset(
    {TOOLCHAIN_POLICY_LOCAL_AUDIT, TOOLCHAIN_POLICY_HERMETIC}
)
STATIC_DRAM_MINIMUM_HEADROOM = 16 * 1024
STATIC_IRAM_MINIMUM_HEADROOM = 20 * 1024
# Project source authorities are relative to the PlatformIO project/action CWD
# (`firmware/`), exactly matching the source identities authenticated by the
# executed SCons compiler trace.  Keeping this policy in the common consumer
# module lets both the producer and every offline evidence consumer enforce the
# same immutable role boundary.  The explicit diagnostic exclusions make the
# filesystem census closed: adding a new source anywhere below `src/` or `lib/`
# cannot silently turn it into a production compiler input.
COMMON_PROJECT_OWNED_COMPILED_TRANSLATION_UNITS = (
    "src/production_main.cpp",
    "lib/rangelink_core/src/alias.cpp",
    "lib/rangelink_core/src/lease_scheduler.cpp",
    "lib/rangelink_core/src/presence_evaluator.cpp",
    "lib/rangelink_core/src/registration.cpp",
    "lib/rangelink_core/src/replay_window.cpp",
)
NONPRODUCTION_PROJECT_OWNED_TRANSLATION_UNITS = (
    "src/FiraCrypto.cpp",
    "src/main.cpp",
)
COMMON_PRODUCTION_LIBRARY_COMPILED_TRANSLATION_UNITS = (
    "lib/rangelink_production/src/admission_control.cpp",
    "lib/rangelink_production/src/ble_application.cpp",
    "lib/rangelink_production/src/ble_channel_renewal.cpp",
    "lib/rangelink_production/src/ble_handshake.cpp",
    "lib/rangelink_production/src/board_identity_bootstrap.cpp",
    "lib/rangelink_production/src/captive_dns.cpp",
    "lib/rangelink_production/src/cbor.cpp",
    "lib/rangelink_production/src/controller_challenge.cpp",
    "lib/rangelink_production/src/controller_rotation.cpp",
    "lib/rangelink_production/src/crypto_provider.cpp",
    "lib/rangelink_production/src/factory_identity.cpp",
    "lib/rangelink_production/src/factory_migration_seed.cpp",
    "lib/rangelink_production/src/factory_runtime_receipt.cpp",
    "lib/rangelink_production/src/factory_runtime_receipt_producer.cpp",
    "lib/rangelink_production/src/lan_control.cpp",
    "lib/rangelink_production/src/lan_protocol.cpp",
    "lib/rangelink_production/src/lan_receipt_journal.cpp",
    "lib/rangelink_production/src/lan_serialization.cpp",
    "lib/rangelink_production/src/legacy_ota_bridge.cpp",
    "lib/rangelink_production/src/migration_authority.cpp",
    "lib/rangelink_production/src/migration_lifecycle.cpp",
    "lib/rangelink_production/src/migration_operational_intent.cpp",
    "lib/rangelink_production/src/ota_coordinator.cpp",
    "lib/rangelink_production/src/ota_factory_normalization.cpp",
    "lib/rangelink_production/src/ota_image_descriptor.cpp",
    "lib/rangelink_production/src/ota_image_descriptor_embedded.cpp",
    "lib/rangelink_production/src/ota_installer_contract.cpp",
    "lib/rangelink_production/src/ota_journal.cpp",
    "lib/rangelink_production/src/ota_reconciliation.cpp",
    "lib/rangelink_production/src/ota_transaction_contract.cpp",
    "lib/rangelink_production/src/owner_recovery.cpp",
    "lib/rangelink_production/src/pairing.cpp",
    "lib/rangelink_production/src/persistent_state.cpp",
    "lib/rangelink_production/src/platform_ble.cpp",
    "lib/rangelink_production/src/platform_clock.cpp",
    "lib/rangelink_production/src/platform_dw3000_spi.cpp",
    "lib/rangelink_production/src/platform_lan.cpp",
    "lib/rangelink_production/src/platform_legacy_ota.cpp",
    "lib/rangelink_production/src/platform_migration.cpp",
    "lib/rangelink_production/src/platform_ota.cpp",
    "lib/rangelink_production/src/platform_security.cpp",
    "lib/rangelink_production/src/platform_uwb.cpp",
    "lib/rangelink_production/src/platform_wifi.cpp",
    "lib/rangelink_production/src/platform_wifi_setup_service.cpp",
    "lib/rangelink_production/src/presence_policy.cpp",
    "lib/rangelink_production/src/product_trust_anchor.cpp",
    "lib/rangelink_production/src/psts_crypto.cpp",
    "lib/rangelink_production/src/registration_access.cpp",
    "lib/rangelink_production/src/registration_configuration.cpp",
    "lib/rangelink_production/src/secure_channel.cpp",
    "lib/rangelink_production/src/signed_ota.cpp",
    "lib/rangelink_production/src/state_capsule_v5.cpp",
    "lib/rangelink_production/src/tls_identity_credential.cpp",
    "lib/rangelink_production/src/tls_identity_package.cpp",
    "lib/rangelink_production/src/tls_identity_rotation.cpp",
    "lib/rangelink_production/src/tls_identity_runtime.cpp",
    "lib/rangelink_production/src/trusted_time.cpp",
    "lib/rangelink_production/src/uwb_control.cpp",
    "lib/rangelink_production/src/uwb_round.cpp",
    "lib/rangelink_production/src/wifi_credential_journal.cpp",
    "lib/rangelink_production/src/wifi_setup_session.cpp",
    "lib/rangelink_production/src/wifi_power_policy.cpp",
    "lib/rangelink_production/src/wire.cpp",
)
ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS = (
    "lib/rangelink_production/src/platform_role1_migration_boot_reconciler.cpp",
    "lib/rangelink_production/src/platform_role1_migration_continuation.cpp",
    "lib/rangelink_production/src/platform_role1_migration_subsystem.cpp",
    "lib/rangelink_production/src/platform_role1_migration_transport.cpp",
    "lib/rangelink_production/src/platform_role1_cutover_parking_adapter.cpp",
    "lib/rangelink_production/src/platform_role1_rescue_installer.cpp",
    "lib/rangelink_production/src/role1_cutover_parking_orchestrator.cpp",
    "lib/rangelink_production/src/role1_cutover_parking_request_store.cpp",
    "lib/rangelink_production/src/role1_migration_transport_journal.cpp",
    "lib/rangelink_production/src/role1_migration_exact_write_pump.cpp",
    "lib/rangelink_production/src/role1_replay_floor_catchup.cpp",
    "lib/rangelink_production/src/platform_role1_migration_journal.cpp",
    "lib/rangelink_production/src/role1_migration_frames.cpp",
    "lib/rangelink_production/src/role1_migration_runtime.cpp",
    "lib/rangelink_production/src/role1_migration_transport_service.cpp",
    "lib/rangelink_production/src/trusted_role1_migration_plan.cpp",
)
ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS = (
    "lib/rangelink_production/src/platform_rescue_ota.cpp",
    "lib/rangelink_production/src/platform_rescue_service.cpp",
    "lib/rangelink_production/src/platform_rescue_transport.cpp",
    "lib/rangelink_production/src/rescue_discovery_scope.cpp",
    "lib/rangelink_production/src/rescue_ota_session.cpp",
    "lib/rangelink_production/src/rescue_transport_binding.cpp",
)
ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS = (
    "lib/rangelink_production/src/platform_v5_operational_boot.cpp",
    "lib/rangelink_production/src/platform_v5_operational_owner.cpp",
    "lib/rangelink_production/src/v5_active_publication.cpp",
)
ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS = (
    *ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS,
)
ROLE2_FORBIDDEN_COMPILED_TRANSLATION_UNITS = (
    *ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS,
    *ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS,
)
ROLE3_FORBIDDEN_COMPILED_TRANSLATION_UNITS = (
    *ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS,
    *ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS,
)
# Role-3 boot and publication surfaces are absent from Role-1/Role-2 ELFs,
# not merely unreachable.  These broad class/function patterns are also the
# positive Role-3 link contract, so archive-discarded implementations cannot
# satisfy a release build.
ROLE3_REQUIRED_SYMBOL_PATTERNS = (
    "ProductionV5OperationalBoot",
    "AtomicV5OperationalBootRootOps",
    "evaluateV5OperationalForwardRollback",
    "V5ActivePublicationCoordinator",
    "_ZN9rangelink10production28ProductionV5OperationalOwner5beginEv",
    "_ZN9rangelink10production28ProductionV5OperationalOwner9reconcileEv",
)
ROLE1_FORBIDDEN_SYMBOL_PATTERNS = (
    "_ZN9rangelink10production25ProductionRescueTransport",
    "_ZN9rangelink10production40ProductionRescueTransportCoordinatorPort",
    "_ZN9rangelink10production25EspRescueTransportRuntime",
    "_ZN9rangelink10production23EspRescueOtaPlatformOps",
    "_ZN9rangelink10production27RescueOtaRole2ServicePolicy",
    "_ZN9rangelink10production37deriveRescueTransportExporterContexts",
    "ProductionV5OperationalOwner",
    *ROLE3_REQUIRED_SYMBOL_PATTERNS,
)
ROLE1_RESTRICTED_SYMBOL_PREFIXES = (
    "_ZN9rangelink10production30ProductionRescueOtaCoordinator",
    "_ZN9rangelink10production32ProductionRescueOtaAuthenticator",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller",
    "_ZN9rangelink10production34makeRescueTransportExporterBinding",
)
ROLE1_ALLOWED_EXACT_SYMBOLS = (
    "_ZN9rangelink10production30ProductionRescueOtaCoordinator12beginInstallEyRNS0_30RescueOtaManifestAuthorizationERNS0_34MigrationRescueOtaSessionAdmissionERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordERKNS0_18OtaTerminalReceiptERNS0_29OtaDurableAuthorityAcceptanceEPhjy",
    "_ZN9rangelink10production30ProductionRescueOtaCoordinator24resumeTargetWriteInstallEyRNS0_30RescueOtaManifestAuthorizationERNS0_34MigrationRescueOtaSessionAdmissionERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordEPhjy",
    "_ZN9rangelink10production32ProductionRescueOtaAuthenticator20consumeInstallClaimsERNS0_35RescueOtaAuthenticatedSessionClaimsE",
    "_ZN9rangelink10production32ProductionRescueOtaAuthenticator5clearEv",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller5stageERNS0_34MigrationRescueOtaSessionAdmissionERKNS0_35RescueOtaAuthenticatedSessionClaimsERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordERKNS0_18OtaTerminalReceiptERNS0_29OtaDurableAuthorityAcceptanceEPhj",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller21stageTargetWriteRetryERNS0_34MigrationRescueOtaSessionAdmissionERKNS0_35RescueOtaAuthenticatedSessionClaimsERNS0_29AtomicMigrationAuthorityStoreERNS0_21AtomicOtaJournalStoreERNS0_19OtaJournalBlobStoreERNS0_16OtaJournalRecordEPhj",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller12cancelStagedEv",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller5resetEb",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller25detachAuthenticatedInputsEb",
    "_ZN9rangelink10production28ProductionRescueOtaInstaller32resetTargetWriteIntentCapabilityEv",
    "_ZN9rangelink10production34makeRescueTransportExporterBindingERKNS0_23RescueOtaSessionBindingERNS0_30RescueTransportExporterBindingE",
)
# These broad Itanium-ABI substrings deliberately bind the role-1 image to the
# complete migration-delivery safety chain, while remaining stable across
# harmless signature changes.  The build producer checks them against the
# defined-symbol table, not raw strings or debug sections.
ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS = (
    "ProductionRole1MigrationSubsystem",
    "ProductionRole1MigrationBootReconciler",
    "ProductionRole1MigrationLocalContinuation",
    "EspRole1MigrationContinuationPlatformOps",
    "AtomicRole1MigrationTransportJournal",
    "EspRole1MigrationTransportJournalBlobStore",
    "Role1MigrationExactWritePump",
    "Role1ReplayFloorCatchUpCoordinator",
    "ProductionRole1MigrationRuntimeFacade",
    "ProductionRole1MigrationLanTransport",
    "ProductionRole1MigrationPlanOwner",
    "ProductionRole1MigrationTransportService",
    "ProductionRole1CutoverParkingAdapter",
)
ROLE1_EXCLUSIVE_FORBIDDEN_SYMBOL_PATTERNS = (
    "TrustedRole1MigrationPlanCoordinator",
    "Role1CutoverParkingOrchestrator",
    "AtomicRole1CutoverParkingRequestStore",
)
ROLE2_REQUIRED_SYMBOL_PATTERNS = (
    "_ZN9rangelink10production25ProductionRescueTransport5begin",
    "_ZN9rangelink10production25EspRescueTransportRuntime",
)
ROLE2_FORBIDDEN_SYMBOL_PATTERNS = (
    "_ZN9rangelink10production23ProductionBleGattServer5begin",
    "_ZN9rangelink10production23ProductionBleGattServer24initializeBluetoothStack",
    "_ZN9rangelink10production23ProductionBleGattServer26startAdvertisingIfPossible",
    "_ZN9rangelink10production23ProductionBleGattServer4loop",
    "_ZN9rangelink10production18ProductionUwbRadio5begin",
    "_ZN9rangelink10production18ProductionUwbRadio9reconcile",
    "_ZN9rangelink10production18ProductionUwbRadio9pollEvent",
    "_ZN9rangelink10production19ProductionLanBridge5begin",
    "_ZN9rangelink10production19ProductionLanBridge4loop",
    "_ZN9rangelink10production19ProductionLanBridge15observeUwbEvent",
    "ProductionV5OperationalOwner",
    *ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
    *ROLE1_EXCLUSIVE_FORBIDDEN_SYMBOL_PATTERNS,
    *ROLE3_REQUIRED_SYMBOL_PATTERNS,
)
# Role-3 is the first image allowed to write the v5 state schema.  The broad
# class-name patterns deliberately survive harmless C++ signature changes,
# while the two exact Itanium prefixes exclude both public and internal v4
# AtomicPersistentStore write paths without excluding its frozen-v4 reader.
ROLE3_FORBIDDEN_SYMBOL_PATTERNS = (
    *ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
    *ROLE1_EXCLUSIVE_FORBIDDEN_SYMBOL_PATTERNS,
    "ProductionRescueMaintenanceService",
    "ProductionRescueTransport",
    "ProductionRescueTransportCoordinatorPort",
    "EspRescueTransportRuntime",
    "ProductionRescueOtaCoordinator",
    "ProductionRescueOtaAuthenticator",
    "ProductionRescueOtaInstaller",
    "EspRescueOtaPlatformOps",
    "RescueOtaRole2ServicePolicy",
    "_ZN9rangelink10production21AtomicPersistentStore6commit",
    "_ZN9rangelink10production21AtomicPersistentStore10commitImpl",
)
MANIFEST_MAGIC = b"RLO2"
MANIFEST_SCHEMA = 2
MANIFEST_TBS_BYTES = 128
MANIFEST_BYTES = 192
MANIFEST_SIGNATURE_DOMAIN = b"RangeLink-v2/ota-manifest-v2-signature"
RELEASE_ATTESTATION_DOMAIN = b"RangeLink-v2/release-attestation-v1"
RELEASE_ATTESTATION_SCHEMA = 1
TRUSTED_BUILDER_ATTESTATION_FILE = "trusted-builder-attestation.json"
TRUSTED_BUILDER_ATTESTATION_DOMAIN = (
    b"RangeLink-v2/trusted-builder-attestation-v1"
)
TRUSTED_BUILDER_ATTESTATION_SCHEMA = 1
TRUSTED_BUILDER_AUTHORITY_POLICY_FILE = "trusted-builder-authority-policy.json"
TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN = (
    b"RangeLink-v2/trusted-builder-authority-policy-v1"
)
TRUSTED_BUILDER_AUTHORITY_POLICY_SCHEMA = 1
RLIC_MAGIC = b"RLIC"
RLIC_SCHEMA = 1
RLIC_BYTES = 64
PRODUCT_ID = bytes.fromhex("524c320045535033325752564457334b")
P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    16,
)
MAX_IMAGE_BYTES = 0x400000
SBV2_SECTOR_BYTES = 4096
SBV2_BLOCK_BYTES = 1216
SBV2_BLOCK_MAGIC = 0xE7
SBV2_RSA_VERSION = 2
ESP_IMAGE_HEADER_BYTES = 24
ESP_SEGMENT_HEADER_BYTES = 8
ESP_APP_DESC_MAGIC = 0xABCD5432
ESP32_CHIP_ID = 0
AT_FDCWD = -100
LINUX_RENAME_NOREPLACE = 0x00000001
DARWIN_RENAME_EXCL = 0x00000004

PARTITIONS = {
    "ota_0": {"slot": 0, "address": 0x030000, "size": MAX_IMAGE_BYTES},
    "ota_1": {"slot": 1, "address": 0x430000, "size": MAX_IMAGE_BYTES},
}

ROLE_CONTRACTS = {
    1: {
        "readerAbi": 5,
        "writerSchema": 4,
        "readableSchemaMask": 0x18,
        "journalAbi": 1,
        "authorityAbi": 1,
        "featureMask": 0,
        "environments": {"rangelink_production"},
    },
    2: {
        "readerAbi": 5,
        "writerSchema": 4,
        "readableSchemaMask": 0x38,
        "journalAbi": 1,
        "authorityAbi": 1,
        "featureMask": 0,
        "environments": {"rangelink_production_rescue"},
    },
    3: {
        "readerAbi": 5,
        "writerSchema": 5,
        "readableSchemaMask": 0x30,
        "journalAbi": 1,
        "authorityAbi": 1,
        "featureMask": 0,
        "environments": {"rangelink_production_v5"},
    },
}

SPEC_KEYS = frozenset(
    {
        "schema",
        "environment",
        "productIdHex",
        "imageRole",
        "readerAbi",
        "writerSchema",
        "readableSchemaMask",
        "journalAbi",
        "authorityAbi",
        "featureMask",
        "softwareVersion",
        "factoryIdentityAuthority",
        "productTrustAnchor",
        "sourceSecureVersion",
        "secureVersion",
        "targetPartition",
    }
)
BUNDLE_FILES = frozenset(
    {
        "image.sbv2.bin",
        "manifest-v2.tbs.bin",
        "manifest-v2.bin",
        BUILD_EVIDENCE_FILE,
        TRUSTED_BUILDER_ATTESTATION_FILE,
        TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
        "release-attestation.tbs.json",
        "release-attestation.sig",
        "release.json",
    }
)


def factory_policy_record() -> dict[str, object]:
    """Return the exact artifact/device lifecycle boundary bound by schema 2."""
    return factory_lifecycle_policy()


def artifact_privacy_record() -> dict[str, object]:
    return {
        "builderOutputs": "restricted-internal-only",
        "releaseBundleContainsHostPathArtifacts": False,
    }


class OtaReleaseError(RuntimeError):
    """A fail-closed release preparation or validation error."""


def fail(message: str) -> None:
    raise OtaReleaseError(message)


def _is_plain_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _require_uint(value: object, bits: int, label: str, *, nonzero: bool = False) -> int:
    if not _is_plain_int(value) or value < 0 or value >= (1 << bits):
        fail(f"{label} must be an unsigned {bits}-bit integer")
    if nonzero and value == 0:
        fail(f"{label} must be nonzero")
    return value


def _require_secure_version(value: object, label: str) -> int:
    version = _require_uint(value, 32, label, nonzero=True)
    if version > 32:
        fail(f"{label} exceeds the ESP32 32-bit SECURE_VERSION popcount capacity")
    return version


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _inside_repository(path: Path) -> bool:
    configured_repository = os.environ.get(
        "RANGELINK_PRODUCTION_REPOSITORY_ROOT"
    )
    repository = (
        Path(configured_repository).expanduser().resolve(strict=True)
        if configured_repository
        else REPOSITORY_DIR.resolve(strict=True)
    )
    candidate = path.expanduser().resolve(strict=False)
    return candidate == repository or candidate.is_relative_to(repository)


def _open_regular_file(
    path: Path,
    label: str,
    *,
    maximum: int,
    private: bool = False,
    outside_repository: bool = False,
) -> tuple[int, Path, os.stat_result]:
    """Open an integrity input once and validate the opened inode.

    Path pre-checks are not a security boundary: a caller could replace a path
    after lstat/resolve but before open.  O_NOFOLLOW plus fstat makes the opened
    inode the boundary; callers which consume bytes use `_read_integrity_file`
    below so validation and use share this descriptor.
    """

    if not hasattr(os, "O_NOFOLLOW"):
        fail("this host cannot safely open release integrity inputs")
    requested = path.expanduser()
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        descriptor = os.open(requested, flags)
    except OSError as error:
        fail(f"{label} cannot be securely opened: {error.strerror or 'open failed'}")
    try:
        status = os.fstat(descriptor)
        mode = stat.S_IMODE(status.st_mode)
        if (
            not stat.S_ISREG(status.st_mode)
            or status.st_size == 0
            or status.st_size > maximum
        ):
            fail(
                f"{label} must be a nonempty regular file no larger than "
                f"{maximum} bytes"
            )
        if status.st_uid != os.getuid():
            fail(f"{label} must be owned by the current user")
        if mode & 0o022:
            fail(f"{label} must not be group- or world-writable")
        if private and mode & 0o077:
            fail(f"{label} must have mode 600 or stricter")
        try:
            resolved = requested.resolve(strict=True)
            named_status = resolved.stat()
        except OSError as error:
            fail(f"{label} changed while it was being opened: {error.strerror}")
        if (named_status.st_dev, named_status.st_ino) != (status.st_dev, status.st_ino):
            fail(f"{label} changed while it was being opened")
        if outside_repository and _inside_repository(resolved):
            fail(f"{label} must be stored outside the Git repository")
        return descriptor, resolved, status
    except Exception:
        os.close(descriptor)
        raise


def _read_integrity_file(
    path: Path,
    label: str,
    *,
    maximum: int,
    private: bool = False,
    outside_repository: bool = False,
) -> tuple[Path, bytes]:
    descriptor, resolved, before = _open_regular_file(
        path,
        label,
        maximum=maximum,
        private=private,
        outside_repository=outside_repository,
    )
    try:
        chunks: list[bytes] = []
        length = 0
        while True:
            chunk = os.read(descriptor, min(1024 * 1024, maximum + 1 - length))
            if not chunk:
                break
            chunks.append(chunk)
            length += len(chunk)
            if length > maximum:
                fail(f"{label} exceeds its maximum allowed size")
        after = os.fstat(descriptor)
        stable_fields = (
            "st_dev",
            "st_ino",
            "st_uid",
            "st_mode",
            "st_size",
            "st_mtime_ns",
            "st_ctime_ns",
        )
        if any(getattr(before, field) != getattr(after, field) for field in stable_fields):
            fail(f"{label} changed while it was being read")
        value = b"".join(chunks)
        if len(value) != before.st_size:
            fail(f"{label} changed while it was being read")
        return resolved, value
    finally:
        os.close(descriptor)


def _snapshot_integrity_file(
    source: Path,
    destination: Path,
    label: str,
    *,
    maximum: int,
) -> bytes:
    _, value = _read_integrity_file(source, label, maximum=maximum)
    _write_exclusive(destination, value)
    return value


def _secure_output_parent(destination: Path) -> tuple[Path, str]:
    unresolved = destination.expanduser().absolute()
    if unresolved.is_symlink() or unresolved.exists():
        fail("output destination must not already exist or be a symlink")
    if _inside_repository(unresolved):
        fail("OTA release output must be outside the Git repository")
    parent = unresolved.parent
    if parent.is_symlink():
        fail("output parent must not be a symlink")
    try:
        resolved_parent = parent.resolve(strict=True)
    except OSError as error:
        fail(f"output parent is missing: {error}")
    status = resolved_parent.stat()
    if not resolved_parent.is_dir() or status.st_uid != os.getuid():
        fail("output parent must be a current-user-owned directory")
    if stat.S_IMODE(status.st_mode) != 0o700:
        fail("output parent must have mode 700")
    return resolved_parent, unresolved.name


def _write_exclusive(path: Path, value: bytes, mode: int = 0o600) -> None:
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0),
        mode,
    )
    failed = True
    try:
        cursor = 0
        while cursor < len(value):
            written = os.write(descriptor, value[cursor:])
            if written <= 0:
                fail(f"short write while creating {path.name}")
            cursor += written
        os.fsync(descriptor)
        failed = False
    finally:
        try:
            os.close(descriptor)
        finally:
            if failed:
                path.unlink(missing_ok=True)
    os.chmod(path, mode)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _rename_noreplace(source: Path, destination: Path) -> None:
    """Atomically publish without ever replacing a racing destination."""

    if os.name == "nt":
        try:
            os.rename(source, destination)
            return
        except FileExistsError:
            fail("output destination appeared before atomic publication")
        except OSError as error:
            fail(f"atomic no-replace publication failed: {error}")

    encoded_source = os.fsencode(source)
    encoded_destination = os.fsencode(destination)
    libc = ctypes.CDLL(None, use_errno=True)
    ctypes.set_errno(0)
    if sys.platform == "darwin" and hasattr(libc, "renamex_np"):
        renamex = libc.renamex_np
        renamex.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
        renamex.restype = ctypes.c_int
        result = renamex(encoded_source, encoded_destination, DARWIN_RENAME_EXCL)
    elif sys.platform.startswith("linux") and hasattr(libc, "renameat2"):
        renameat2 = libc.renameat2
        renameat2.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        renameat2.restype = ctypes.c_int
        result = renameat2(
            AT_FDCWD,
            encoded_source,
            AT_FDCWD,
            encoded_destination,
            LINUX_RENAME_NOREPLACE,
        )
    else:
        fail("this host lacks an atomic no-replace rename primitive")
    if result == 0:
        return
    error_number = ctypes.get_errno()
    if error_number in (errno.EEXIST, errno.ENOTEMPTY):
        fail("output destination appeared before atomic publication")
    fail(
        "atomic no-replace publication failed: "
        f"{os.strerror(error_number) if error_number else 'unknown error'}"
    )


def atomic_write_output(path: Path, value: bytes) -> Path:
    parent, name = _secure_output_parent(path)
    temporary = Path(tempfile.mkdtemp(prefix=f".{name}.tmp-", dir=parent))
    os.chmod(temporary, 0o700)
    staged = temporary / "value"
    try:
        _write_exclusive(staged, value)
        final = parent / name
        _rename_noreplace(staged, final)
        os.rmdir(temporary)
        _fsync_directory(parent)
        return final
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            fail(f"JSON contains duplicate key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    fail(f"JSON contains non-finite numeric constant: {value}")


def _decode_json_object(encoded: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(
            encoded,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeError, json.JSONDecodeError) as error:
        fail(f"{label} is invalid JSON: {error}")
    if not isinstance(value, dict):
        fail(f"{label} must contain a JSON object")
    return value


def _load_json(path: Path, label: str, maximum: int) -> tuple[Path, dict[str, Any], bytes]:
    source, encoded = _read_integrity_file(path, label, maximum=maximum)
    value = _decode_json_object(encoded, label)
    return source, value, encoded


def canonical_json(value: object) -> bytes:
    try:
        encoded = json.dumps(
            value,
            allow_nan=False,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    except (TypeError, ValueError) as error:
        fail(f"value cannot be encoded as canonical JSON: {error}")
    return (encoded + "\n").encode("utf-8")


def role_compiled_translation_unit_authority(
    image_role: int,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return the exact project-relative required/forbidden source sets."""

    if not _is_plain_int(image_role):
        fail("production role translation-unit authority image role is invalid")
    if image_role == 1:
        required = ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS
        forbidden = ROLE1_FORBIDDEN_COMPILED_TRANSLATION_UNITS
    elif image_role == 2:
        required = ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS
        forbidden = ROLE2_FORBIDDEN_COMPILED_TRANSLATION_UNITS
    elif image_role == 3:
        required = ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS
        forbidden = ROLE3_FORBIDDEN_COMPILED_TRANSLATION_UNITS
    else:
        fail("production role translation-unit authority image role is invalid")

    for label, values in (("required", required), ("forbidden", forbidden)):
        if not values or len(values) != len(set(values)):
            fail(f"production {label} role translation-unit authority is invalid")
        for value in values:
            parts = value.split("/")
            if (
                not value.startswith("lib/rangelink_production/src/")
                or value.startswith("/")
                or "\\" in value
                or any(part in {"", ".", ".."} for part in parts)
                or not value.endswith((".c", ".cc", ".cpp", ".cxx", ".s", ".S"))
            ):
                fail(
                    f"production {label} role translation-unit authority "
                    "contains a noncanonical project-relative path"
                )
    if set(required) & set(forbidden):
        fail("production role translation-unit authorities overlap")
    return required, forbidden


def role_compiled_translation_unit_allowlist(
    image_role: int,
) -> tuple[str, ...]:
    """Return the exact production-library source set executed by one role."""

    # Role 1 intentionally compiles the bounded Role-2 rescue leaf TUs used by
    # its migration installer.  Their exported service surfaces remain limited
    # independently by the Role-1 defined-symbol allow/deny contract.  Role 2
    # and Role 3 compile only their own dedicated TUs plus the common core.
    role_compiled_translation_unit_authority(image_role)
    if image_role == 1:
        role_sources = (
            *ROLE1_REQUIRED_COMPILED_TRANSLATION_UNITS,
            *ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS,
        )
    elif image_role == 2:
        role_sources = ROLE2_REQUIRED_COMPILED_TRANSLATION_UNITS
    elif image_role == 3:
        role_sources = ROLE3_REQUIRED_COMPILED_TRANSLATION_UNITS
    else:  # The authority call above always rejects this branch.
        raise AssertionError("unreachable image role")
    allowed = (*COMMON_PRODUCTION_LIBRARY_COMPILED_TRANSLATION_UNITS, *role_sources)
    if len(allowed) != len(set(allowed)):
        fail("production role translation-unit allowlist overlaps")
    for value in allowed:
        parts = value.split("/")
        if (
            not value.startswith("lib/rangelink_production/src/")
            or value.startswith("/")
            or "\\" in value
            or any(part in {"", ".", ".."} for part in parts)
            or not value.endswith((".c", ".cc", ".cpp", ".cxx", ".s", ".S"))
        ):
            fail("production role translation-unit allowlist contains an invalid path")
    return allowed


def role_project_owned_translation_unit_allowlist(
    image_role: int,
) -> tuple[str, ...]:
    """Return the exact `src/` plus `lib/` compiler-source closure for one role."""

    allowed = (
        *COMMON_PROJECT_OWNED_COMPILED_TRANSLATION_UNITS,
        *role_compiled_translation_unit_allowlist(image_role),
    )
    if len(allowed) != len(set(allowed)):
        fail("production project-owned translation-unit allowlist overlaps")
    for value in allowed:
        parts = value.split("/")
        if (
            not value.startswith(("src/", "lib/"))
            or value.startswith("/")
            or "\\" in value
            or any(part in {"", ".", ".."} for part in parts)
            or not value.endswith((".c", ".cc", ".cpp", ".cxx", ".s", ".S"))
        ):
            fail(
                "production project-owned translation-unit allowlist "
                "contains an invalid path"
            )
    return allowed


def role_compiled_translation_unit_set_sha256(values: tuple[str, ...]) -> str:
    """Digest one exact source set using the trace consumer's wire format."""

    if not isinstance(values, tuple) or not values:
        fail("production role translation-unit digest input is invalid")
    # The authority selector owns path validation and callers pass one of its
    # immutable tuples.  This duplicate/canonical-order check prevents a future
    # caller from obtaining an ambiguous digest from an ad-hoc tuple.
    if len(values) != len(set(values)) or any(not isinstance(item, str) for item in values):
        fail("production role translation-unit digest input is invalid")
    return hashlib.sha256(canonical_json(sorted(values))).hexdigest()


def _strict_equal(actual: object, expected: object) -> bool:
    """JSON equality which never treats bool/float as an integer."""

    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        if set(actual) != set(expected):
            return False
        return all(_strict_equal(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _strict_equal(left, right) for left, right in zip(actual, expected)
        )
    return actual == expected


def _require_sha256_hex(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        fail(f"{label} must be an exact lowercase SHA-256 hex string")
    return value


def _require_build_timestamp(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", value
    ):
        fail("build evidence invocation.startedAtUtc must be canonical UTC seconds")
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        fail("build evidence invocation.startedAtUtc is not a valid UTC timestamp")
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        fail("build evidence invocation.startedAtUtc is noncanonical")
    return value


def _require_build_version(value: object, label: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 256
        or value.strip() != value
        or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 .,_+()=-]{0,255}", value) is None
    ):
        fail(
            f"{label} must be a bounded path-free ASCII version string"
        )
    return value


@dataclass(frozen=True)
class ReleaseSpec:
    environment: str
    product_id: bytes
    image_role: int
    reader_abi: int
    writer_schema: int
    readable_schema_mask: int
    journal_abi: int
    authority_abi: int
    feature_mask: int
    software_version: int
    source_secure_version: int
    secure_version: int
    target_partition_name: str
    factory_identity_authority: FactoryIdentityAuthority
    product_trust_anchor: ProductTrustAnchor

    @property
    def partition(self) -> dict[str, int]:
        return PARTITIONS[self.target_partition_name]

    def contract_json(self) -> dict[str, object]:
        return {
            "authorityAbi": self.authority_abi,
            "environment": self.environment,
            "featureMask": self.feature_mask,
            "imageRole": self.image_role,
            "journalAbi": self.journal_abi,
            "productIdHex": self.product_id.hex(),
            "readableSchemaMask": self.readable_schema_mask,
            "readerAbi": self.reader_abi,
            "secureVersion": self.secure_version,
            "softwareVersion": self.software_version,
            "writerSchema": self.writer_schema,
        }

    def spec_json(self) -> dict[str, object]:
        return {
            "schema": RELEASE_SPEC_SCHEMA,
            **self.contract_json(),
            "factoryIdentityAuthority": self.factory_identity_authority.record(),
            "productTrustAnchor": self.product_trust_anchor.record(),
            "sourceSecureVersion": self.source_secure_version,
            "targetPartition": self.target_partition_name,
        }


def parse_release_spec(path: Path) -> tuple[ReleaseSpec, str]:
    _, value, encoded = _load_json(path, "release spec", 64 * 1024)
    if canonical_json(value) != encoded:
        fail("release spec must be canonical JSON")
    if frozenset(value) != SPEC_KEYS:
        missing = sorted(SPEC_KEYS - frozenset(value))
        extra = sorted(frozenset(value) - SPEC_KEYS)
        fail(f"release spec key allowlist mismatch (missing={missing}, extra={extra})")
    if not _is_plain_int(value["schema"]) or value["schema"] != RELEASE_SPEC_SCHEMA:
        fail("unsupported release spec schema")
    environment = value["environment"]
    if not isinstance(environment, str) or not environment:
        fail("environment must be a nonempty string")
    product_hex = value["productIdHex"]
    if not isinstance(product_hex, str) or product_hex != PRODUCT_ID.hex():
        fail("productIdHex is not the exact RangeLink production product ID")
    image_role = _require_uint(value["imageRole"], 8, "imageRole", nonzero=True)
    role_contract = ROLE_CONTRACTS.get(image_role)
    if role_contract is None:
        fail("imageRole is not in the current production allowlist")
    if environment not in role_contract["environments"]:
        fail("environment is not allowed for imageRole")
    fields = {
        "readerAbi": _require_uint(value["readerAbi"], 16, "readerAbi", nonzero=True),
        "writerSchema": _require_uint(
            value["writerSchema"], 16, "writerSchema", nonzero=True
        ),
        "readableSchemaMask": _require_uint(
            value["readableSchemaMask"], 32, "readableSchemaMask"
        ),
        "journalAbi": _require_uint(
            value["journalAbi"], 16, "journalAbi", nonzero=True
        ),
        "authorityAbi": _require_uint(
            value["authorityAbi"], 16, "authorityAbi", nonzero=True
        ),
        "featureMask": _require_uint(value["featureMask"], 32, "featureMask"),
    }
    for name, expected in role_contract.items():
        if name == "environments":
            continue
        if fields[name] != expected:
            fail(f"{name} violates the exact image-role contract")
    software_version = _require_uint(
        value["softwareVersion"], 64, "softwareVersion", nonzero=True
    )
    secure_version = _require_secure_version(value["secureVersion"], "secureVersion")
    source_secure_version = _require_secure_version(
        value["sourceSecureVersion"], "sourceSecureVersion"
    )
    if secure_version != source_secure_version:
        fail(
            "current Phase 2 tooling requires secureVersion to exactly equal "
            "sourceSecureVersion; typed floor-advance authorization is not implemented"
        )
    try:
        factory_identity_authority = factory_identity_authority_from_record(
            value["factoryIdentityAuthority"]
        )
        product_trust_anchor = product_trust_anchor_from_record(
            value["productTrustAnchor"]
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    if factory_identity_authority.spki_sha256 == product_trust_anchor.spki_sha256:
        fail("factory identity and TLS product-CA authorities must use distinct keys")
    target = value["targetPartition"]
    if not isinstance(target, str) or target not in PARTITIONS:
        fail("targetPartition must be exactly ota_0 or ota_1")
    spec = ReleaseSpec(
        environment=environment,
        product_id=PRODUCT_ID,
        image_role=image_role,
        reader_abi=fields["readerAbi"],
        writer_schema=fields["writerSchema"],
        readable_schema_mask=fields["readableSchemaMask"],
        journal_abi=fields["journalAbi"],
        authority_abi=fields["authorityAbi"],
        feature_mask=fields["featureMask"],
        software_version=software_version,
        source_secure_version=source_secure_version,
        secure_version=secure_version,
        target_partition_name=target,
        factory_identity_authority=factory_identity_authority,
        product_trust_anchor=product_trust_anchor,
    )
    return spec, sha256_bytes(encoded)


def _xor_checksum(data: bytes) -> int:
    checksum = 0xEF
    for byte in data:
        checksum ^= byte
    return checksum


@dataclass(frozen=True)
class EspImageInfo:
    logical_size: int
    logical_sha256: str
    app_secure_version: int


def inspect_unsigned_esp_image(value: bytes, *, allow_sbv2_padding: bool) -> EspImageInfo:
    if len(value) < ESP_IMAGE_HEADER_BYTES or len(value) > MAX_IMAGE_BYTES:
        fail("ESP application image has an invalid size")
    if value[0] != 0xE9:
        fail("ESP application image magic is invalid")
    segment_count = value[1]
    if segment_count == 0 or segment_count > 16:
        fail("ESP application image segment count is invalid")
    if struct.unpack_from("<H", value, 12)[0] != ESP32_CHIP_ID:
        fail("ESP application image is not built for ESP32")
    if value[23] != 1:
        fail("ESP application image must have its appended SHA-256 enabled")
    cursor = ESP_IMAGE_HEADER_BYTES
    checksum = 0xEF
    app_secure_version: int | None = None
    for index in range(segment_count):
        if cursor + ESP_SEGMENT_HEADER_BYTES > len(value):
            fail("ESP segment header is truncated")
        _, segment_length = struct.unpack_from("<II", value, cursor)
        cursor += ESP_SEGMENT_HEADER_BYTES
        if segment_length == 0 or segment_length % 4 != 0:
            fail("ESP segment length is invalid")
        end = cursor + segment_length
        if end < cursor or end > len(value):
            fail("ESP segment data is truncated")
        segment = value[cursor:end]
        checksum ^= _xor_checksum(segment) ^ 0xEF
        if index == 0:
            if len(segment) < 8 or struct.unpack_from("<I", segment, 0)[0] != ESP_APP_DESC_MAGIC:
                fail("ESP application descriptor is missing from segment zero")
            app_secure_version = struct.unpack_from("<I", segment, 4)[0]
        cursor = end
    checksum_offset = ((cursor + 1 + 15) // 16) * 16 - 1
    hashed_end = checksum_offset + 1
    logical_end = hashed_end + 32
    if logical_end > len(value):
        fail("ESP image checksum or appended digest is truncated")
    if value[checksum_offset] != checksum:
        fail("ESP image XOR checksum is invalid")
    if hashlib.sha256(value[:hashed_end]).digest() != value[hashed_end:logical_end]:
        fail("ESP image appended SHA-256 is invalid")
    if allow_sbv2_padding:
        if any(byte != 0xFF for byte in value[logical_end:]):
            fail("Secure Boot v2 alignment padding must be all 0xff")
    elif logical_end != len(value):
        fail("unsigned ESP image contains trailing bytes or a signature block")
    assert app_secure_version is not None
    if app_secure_version == 0:
        fail("ESP app descriptor secure_version must be nonzero")
    return EspImageInfo(logical_end, sha256_bytes(value[:logical_end]), app_secure_version)


def decode_rlic(value: bytes) -> dict[str, object]:
    if len(value) != RLIC_BYTES or value[:4] != RLIC_MAGIC:
        fail("RLIC descriptor framing is invalid")
    if struct.unpack_from(">H", value, 4)[0] != RLIC_SCHEMA:
        fail("RLIC descriptor schema is unsupported")
    if struct.unpack_from(">H", value, 6)[0] != RLIC_BYTES:
        fail("RLIC descriptor length is invalid")
    if value[9] != 0 or any(value[54:64]):
        fail("RLIC descriptor reserved bytes are nonzero")
    descriptor: dict[str, object] = {
        "imageRole": value[8],
        "readerAbi": struct.unpack_from(">H", value, 10)[0],
        "writerSchema": struct.unpack_from(">H", value, 12)[0],
        "journalAbi": struct.unpack_from(">H", value, 14)[0],
        "authorityAbi": struct.unpack_from(">H", value, 16)[0],
        "featureMask": struct.unpack_from(">I", value, 18)[0],
        "readableSchemaMask": struct.unpack_from(">I", value, 22)[0],
        "softwareVersion": struct.unpack_from(">Q", value, 26)[0],
        "secureVersion": struct.unpack_from(">I", value, 34)[0],
        "productIdHex": value[38:54].hex(),
    }
    role = descriptor["imageRole"]
    contract = ROLE_CONTRACTS.get(role) if _is_plain_int(role) else None
    if contract is None:
        fail("RLIC image role is not allowed")
    for name, expected in contract.items():
        if name != "environments" and descriptor[name] != expected:
            fail(f"RLIC {name} violates the image-role contract")
    if descriptor["softwareVersion"] == 0 or descriptor["secureVersion"] == 0:
        fail("RLIC release versions must be nonzero")
    _require_secure_version(descriptor["secureVersion"], "RLIC secureVersion")
    if descriptor["productIdHex"] != PRODUCT_ID.hex():
        fail("RLIC product ID is not RangeLink production")
    return descriptor


def _find_exact_rlic_with_bytes(image: bytes) -> tuple[dict[str, object], bytes]:
    candidates: list[tuple[dict[str, object], bytes]] = []
    cursor = 0
    while True:
        offset = image.find(RLIC_MAGIC, cursor)
        if offset < 0:
            break
        if offset + RLIC_BYTES <= len(image):
            try:
                encoded = image[offset : offset + RLIC_BYTES]
                candidates.append((decode_rlic(encoded), encoded))
            except OtaReleaseError:
                pass
        cursor = offset + 1
    if len(candidates) != 1:
        fail(f"signed image must contain exactly one valid RLIC descriptor, found {len(candidates)}")
    return candidates[0]


def find_exact_rlic(image: bytes) -> dict[str, object]:
    return _find_exact_rlic_with_bytes(image)[0]


def descriptor_matches_spec(descriptor: dict[str, object], spec: ReleaseSpec) -> None:
    # The descriptor intentionally has no environment or partition field.
    # Compare every actual wire-bound build field and leave the exact target
    # partition to the manifest codec.
    expected = spec.contract_json().copy()
    expected.pop("environment")
    if descriptor != expected:
        fail("embedded RLIC descriptor does not match the release build contract")


@dataclass(frozen=True)
class TrustedBuilderAuthorityPolicy:
    value: bytes
    sha256: str
    record: dict[str, object]
    approved_builder_authority_public_key_spki_sha256: str
    approved_builder_image_digest: str
    policy_authority_public_key_spki_sha256: str


@dataclass(frozen=True)
class TrustedBuilderAttestation:
    value: bytes
    sha256: str
    record: dict[str, object]
    tbs: bytes
    authority_public_key_spki_sha256: str


@dataclass(frozen=True)
class ProductionBuildEvidence:
    value: bytes
    sha256: str
    record: dict[str, object]
    firmware_size: int
    firmware_sha256: str
    app_secure_version: int
    descriptor: dict[str, object]
    descriptor_sha256: str
    factory_identity_authority: FactoryIdentityAuthority
    product_trust_anchor: ProductTrustAnchor
    product_trust_anchor_descriptor_sha256: str
    product_trust_anchor_descriptor_size: int
    build_root_policy: str
    toolchain_execution_policy: str
    execution_evidence: dict[str, object]
    memory_budget: dict[str, object]
    role_isolation: dict[str, object]
    trusted_builder_attestation: TrustedBuilderAttestation | None
    trusted_builder_authority_policy: TrustedBuilderAuthorityPolicy | None


def _validate_build_memory_budget(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {
        "classification",
        "productionRuntimeQualification",
        "runtimeHighWaterGate",
        "schema",
        "staticDram",
        "staticIram",
    }:
        fail("production build evidence memory budget record is invalid")
    if (
        not _is_plain_int(value.get("schema"))
        or value.get("schema") != 1
        or value.get("classification") != "static-link-budget-only"
        or value.get("productionRuntimeQualification")
        != "external-hardware-blocker"
        or value.get("runtimeHighWaterGate")
        != "external-hardware-phase8-required"
    ):
        fail("production build evidence memory budget policy is invalid")
    policies = {
        "staticDram": (
            "dram0_0_seg",
            0x3FFBDB5C,
            0x1E6A4,
            STATIC_DRAM_MINIMUM_HEADROOM,
            {".dram0.data", ".dram0.bss", ".noinit"},
            (".dram0.data", ".noinit", ".dram0.bss"),
        ),
        "staticIram": (
            "iram0_0_seg",
            0x40080000,
            0x20000,
            STATIC_IRAM_MINIMUM_HEADROOM,
            {
                ".iram0.vectors",
                ".iram0.text",
                ".iram0.text_end",
                ".iram0.data",
                ".iram0.bss",
            },
            (
                ".iram0.vectors",
                ".iram0.text",
                ".iram0.text_end",
                ".iram0.data",
                ".iram0.bss",
            ),
        ),
    }
    for record_name, (
        region_name,
        expected_origin,
        expected_capacity,
        minimum,
        section_names,
        ordered_names,
    ) in policies.items():
        record = value.get(record_name)
        if not isinstance(record, dict) or set(record) != {
            "capacityBytes",
            "endAddress",
            "headroomBytes",
            "minimumHeadroomBytes",
            "origin",
            "paddingBytes",
            "payloadBytes",
            "payloadSections",
            "region",
            "reservedBytes",
        }:
            fail(f"production build evidence {record_name} record is invalid")
        origin = _require_uint(
            record.get("origin"), 32, f"build evidence {record_name}.origin"
        )
        capacity = _require_uint(
            record.get("capacityBytes"),
            32,
            f"build evidence {record_name}.capacityBytes",
            nonzero=True,
        )
        endpoint = _require_uint(
            record.get("endAddress"),
            32,
            f"build evidence {record_name}.endAddress",
            nonzero=True,
        )
        headroom = _require_uint(
            record.get("headroomBytes"),
            32,
            f"build evidence {record_name}.headroomBytes",
        )
        payload = _require_uint(
            record.get("payloadBytes"),
            32,
            f"build evidence {record_name}.payloadBytes",
            nonzero=True,
        )
        reserved = _require_uint(
            record.get("reservedBytes"),
            32,
            f"build evidence {record_name}.reservedBytes",
        )
        padding = _require_uint(
            record.get("paddingBytes"),
            32,
            f"build evidence {record_name}.paddingBytes",
        )
        if (
            record.get("region") != region_name
            or origin != expected_origin
            or capacity != expected_capacity
            or not _is_plain_int(record.get("minimumHeadroomBytes"))
            or record.get("minimumHeadroomBytes") != minimum
            or endpoint != origin + reserved + payload + padding
            or endpoint > origin + capacity
            or reserved + payload + padding + headroom != capacity
            or headroom < minimum
        ):
            fail(f"production build evidence {record_name} budget is invalid")
        sections = record.get("payloadSections")
        if not isinstance(sections, dict) or set(sections) != section_names:
            fail(f"production build evidence {record_name} sections are invalid")
        decoded_sections: dict[str, tuple[int, int]] = {}
        for section_name in sorted(section_names):
            section = sections.get(section_name)
            if not isinstance(section, dict) or set(section) != {"address", "size"}:
                fail(
                    f"production build evidence {record_name} section is invalid: "
                    f"{section_name}"
                )
            address = _require_uint(
                section.get("address"),
                32,
                f"build evidence {record_name}.{section_name}.address",
            )
            size = _require_uint(
                section.get("size"),
                32,
                f"build evidence {record_name}.{section_name}.size",
            )
            if (
                address < origin
                or size > capacity
                or address - origin > capacity - size
            ):
                fail(
                    f"production build evidence {record_name} section is out of range"
                )
            decoded_sections[section_name] = (address, size)
        first_address = decoded_sections[ordered_names[0]][0]
        if first_address != origin + reserved:
            fail(
                f"production build evidence {record_name} first section "
                "does not match reserved bytes"
            )
        previous_end: int | None = None
        for section_name in ordered_names:
            address, size = decoded_sections[section_name]
            if previous_end is not None:
                # Mirror the pinned ESP-IDF esp32 linker contract used by the
                # producer: only .dram0.bss may consume an ALIGN(8) gap.
                expected_address = (
                    (previous_end + 7) & ~7
                    if section_name == ".dram0.bss"
                    else previous_end
                )
                if address != expected_address:
                    fail(
                        f"production build evidence {record_name} section "
                        f"ordering is invalid: {section_name}"
                    )
            previous_end = address + size
        if previous_end != endpoint:
            fail(
                f"production build evidence {record_name} endpoint is not "
                "bound to its final section"
            )
        payload_section_names = (
            {".dram0.data", ".dram0.bss", ".noinit"}
            if record_name == "staticDram"
            else {".iram0.vectors", ".iram0.text"}
        )
        if (
            sum(decoded_sections[name][1] for name in payload_section_names)
            != payload
            or endpoint - first_address - payload != padding
        ):
            fail(f"production build evidence {record_name} usage is inconsistent")
    return value


def _validate_build_role_isolation(
    value: object, image_role: int
) -> dict[str, object]:
    if not isinstance(value, dict) or set(value) != {
        "allowedExactSymbols",
        "definedSymbolSetSha256",
        "forbiddenSymbolPatterns",
        "imageRole",
        "requiredSymbolPatterns",
        "restrictedSymbolPrefixes",
        "schema",
    }:
        fail("production build evidence role-isolation record is invalid")
    if image_role == 1:
        required = [
            "app_main",
            *ROLE1_ALLOWED_EXACT_SYMBOLS,
            *ROLE1_MIGRATION_REQUIRED_SYMBOL_PATTERNS,
        ]
        forbidden = list(ROLE1_FORBIDDEN_SYMBOL_PATTERNS)
        allowed_exact = list(ROLE1_ALLOWED_EXACT_SYMBOLS)
        restricted_prefixes = list(ROLE1_RESTRICTED_SYMBOL_PREFIXES)
    elif image_role == 2:
        required = ["app_main", *ROLE2_REQUIRED_SYMBOL_PATTERNS]
        forbidden = list(ROLE2_FORBIDDEN_SYMBOL_PATTERNS)
        allowed_exact = []
        restricted_prefixes = []
    elif image_role == 3:
        required = ["app_main", *ROLE3_REQUIRED_SYMBOL_PATTERNS]
        forbidden = list(ROLE3_FORBIDDEN_SYMBOL_PATTERNS)
        allowed_exact = []
        restricted_prefixes = []
    else:
        fail("production build evidence image role is unsupported")
    if (
        not _is_plain_int(value.get("schema"))
        or value.get("schema") != 1
        or not _is_plain_int(value.get("imageRole"))
        or value.get("imageRole") != image_role
        or not _strict_equal(value.get("requiredSymbolPatterns"), required)
        or not _strict_equal(value.get("forbiddenSymbolPatterns"), forbidden)
        or not _strict_equal(value.get("allowedExactSymbols"), allowed_exact)
        or not _strict_equal(
            value.get("restrictedSymbolPrefixes"), restricted_prefixes
        )
    ):
        fail("production build evidence role-isolation policy is invalid")
    _require_sha256_hex(
        value.get("definedSymbolSetSha256"),
        "build evidence roleIsolation.definedSymbolSetSha256",
    )
    return value


def _validate_build_execution_evidence(
    value: object,
    artifacts: dict[str, object],
    firmware: dict[str, object],
    image_role: int,
) -> dict[str, object]:
    expected_keys = {
        "actionPlanSha256",
        "actionPlanSetSha256",
        "buildInventorySha256",
        "displayCount",
        "executedWorkspaceTranslationUnitCount",
        "executedWorkspaceTranslationUnitSetSha256",
        "flashPlan",
        "forbiddenRoleTranslationUnitCount",
        "forbiddenRoleTranslationUnitSetSha256",
        "graphSha256",
        "localEvidencePolicy",
        "outputCount",
        "outputManifestSha256",
        "phaseChainSha256",
        "phaseReceiptSha256",
        "phaseReceiptSize",
        "phaseRecordCount",
        "postCount",
        "productionLibraryTranslationUnitCount",
        "productionLibraryTranslationUnitSetSha256",
        "projectOwnedTranslationUnitCount",
        "projectOwnedTranslationUnitSetSha256",
        "productionSignable",
        "responseCount",
        "requiredRoleTranslationUnitCount",
        "requiredRoleTranslationUnitSetSha256",
        "schema",
        "spawnCount",
        "terminalMarkerSha256",
        "traceChainSha256",
        "traceRecordCount",
        "traceSha256",
        "traceSize",
    }
    if not isinstance(value, dict) or set(value) != expected_keys:
        fail("production build execution evidence key allowlist mismatch")
    if not _is_plain_int(value.get("schema")) or value["schema"] != 3:
        fail("production build execution evidence policy is invalid")
    policy = value.get("localEvidencePolicy")
    production_signable = value.get("productionSignable")
    if not (
        (
            policy == "owner-controlled-preproduction-nonsignable"
            and production_signable is False
        )
        or (
            policy == TRUSTED_EXECUTION_EVIDENCE_POLICY
            and production_signable is True
        )
    ):
        fail("production build execution evidence policy is invalid")

    for field in (
        "actionPlanSha256",
        "actionPlanSetSha256",
        "buildInventorySha256",
        "executedWorkspaceTranslationUnitSetSha256",
        "forbiddenRoleTranslationUnitSetSha256",
        "graphSha256",
        "outputManifestSha256",
        "phaseChainSha256",
        "phaseReceiptSha256",
        "productionLibraryTranslationUnitSetSha256",
        "projectOwnedTranslationUnitSetSha256",
        "requiredRoleTranslationUnitSetSha256",
        "terminalMarkerSha256",
        "traceChainSha256",
        "traceSha256",
    ):
        _require_sha256_hex(
            value.get(field), f"build evidence executionEvidence.{field}"
        )

    phase_receipt_size = _require_uint(
        value.get("phaseReceiptSize"),
        64,
        "build evidence executionEvidence.phaseReceiptSize",
        nonzero=True,
    )
    trace_size = _require_uint(
        value.get("traceSize"),
        64,
        "build evidence executionEvidence.traceSize",
        nonzero=True,
    )
    phase_record_count = _require_uint(
        value.get("phaseRecordCount"),
        32,
        "build evidence executionEvidence.phaseRecordCount",
        nonzero=True,
    )
    trace_record_count = _require_uint(
        value.get("traceRecordCount"),
        32,
        "build evidence executionEvidence.traceRecordCount",
        nonzero=True,
    )
    if (
        phase_receipt_size > 128 * 1024 * 1024
        or trace_size > 512 * 1024 * 1024
        or phase_record_count > 10_000
        or trace_record_count > 500_000
    ):
        fail("production build execution evidence resource bounds are invalid")

    counts = {
        field: _require_uint(
            value.get(field),
            32,
            f"build evidence executionEvidence.{field}",
            nonzero=field != "responseCount",
        )
        for field in (
            "displayCount",
            "spawnCount",
            "postCount",
            "responseCount",
            "outputCount",
        )
    }
    if (
        counts["displayCount"] > trace_record_count
        or counts["spawnCount"] > trace_record_count
        or counts["postCount"] > trace_record_count
        or counts["responseCount"] > counts["spawnCount"]
    ):
        fail("production build execution evidence counts are inconsistent")

    # These counts bind the exact role source authorities authenticated by the
    # executed SCons compiler trace.  `forbiddenRoleTranslationUnitCount` is
    # the nonempty deny-authority set size, not a count of forbidden sources
    # observed in a passing trace (which is necessarily zero).
    role_translation_unit_counts = {
        field: _require_uint(
            value.get(field),
            32,
            f"build evidence executionEvidence.{field}",
            nonzero=True,
        )
        for field in (
            "executedWorkspaceTranslationUnitCount",
            "requiredRoleTranslationUnitCount",
            "forbiddenRoleTranslationUnitCount",
        )
    }
    production_library_translation_unit_count = _require_uint(
        value.get("productionLibraryTranslationUnitCount"),
        32,
        "build evidence executionEvidence."
        "productionLibraryTranslationUnitCount",
        nonzero=True,
    )
    project_owned_translation_unit_count = _require_uint(
        value.get("projectOwnedTranslationUnitCount"),
        32,
        "build evidence executionEvidence.projectOwnedTranslationUnitCount",
        nonzero=True,
    )
    if (
        any(count > 100_000 for count in role_translation_unit_counts.values())
        or production_library_translation_unit_count > 100_000
        or project_owned_translation_unit_count > 100_000
        or production_library_translation_unit_count
        > project_owned_translation_unit_count
        or project_owned_translation_unit_count
        > role_translation_unit_counts["executedWorkspaceTranslationUnitCount"]
        or role_translation_unit_counts[
            "executedWorkspaceTranslationUnitCount"
        ]
        > counts["spawnCount"]
        or role_translation_unit_counts["requiredRoleTranslationUnitCount"]
        > role_translation_unit_counts[
            "executedWorkspaceTranslationUnitCount"
        ]
        or value["requiredRoleTranslationUnitSetSha256"]
        == value["forbiddenRoleTranslationUnitSetSha256"]
    ):
        fail(
            "production build execution evidence role translation-unit "
            "authorities are inconsistent"
        )

    required_role_sources, forbidden_role_sources = (
        role_compiled_translation_unit_authority(image_role)
    )
    allowed_role_sources = role_compiled_translation_unit_allowlist(image_role)
    allowed_project_sources = role_project_owned_translation_unit_allowlist(
        image_role
    )
    expected_role_authority = {
        "requiredRoleTranslationUnitCount": len(required_role_sources),
        "requiredRoleTranslationUnitSetSha256": (
            role_compiled_translation_unit_set_sha256(required_role_sources)
        ),
        "forbiddenRoleTranslationUnitCount": len(forbidden_role_sources),
        "forbiddenRoleTranslationUnitSetSha256": (
            role_compiled_translation_unit_set_sha256(forbidden_role_sources)
        ),
        "productionLibraryTranslationUnitCount": len(allowed_role_sources),
        "productionLibraryTranslationUnitSetSha256": (
            role_compiled_translation_unit_set_sha256(allowed_role_sources)
        ),
        "projectOwnedTranslationUnitCount": len(allowed_project_sources),
        "projectOwnedTranslationUnitSetSha256": (
            role_compiled_translation_unit_set_sha256(allowed_project_sources)
        ),
    }
    if any(
        value.get(field) != expected
        for field, expected in expected_role_authority.items()
    ):
        fail(
            "production build execution evidence role translation-unit "
            "authority differs from the image-role policy"
        )

    flash_plan = value.get("flashPlan")
    expected_flash_plan = (
        ("0x1000", "bootloader.bin", "bootloader", artifacts),
        ("0x10000", "partitions.bin", "partitions", artifacts),
        ("0x18000", "boot_app0.bin", "bootApp0", artifacts),
        ("0x30000", "firmware.bin", "firmware", {"firmware": firmware}),
    )
    if (
        not isinstance(flash_plan, list)
        or len(flash_plan) != len(expected_flash_plan)
    ):
        fail("production build execution evidence flash plan is invalid")
    for index, (entry, expected) in enumerate(
        zip(flash_plan, expected_flash_plan)
    ):
        offset, image_name, receipt_name, receipts = expected
        if (
            not isinstance(entry, dict)
            or set(entry) != {"image", "offset"}
            or not _strict_equal(entry.get("offset"), offset)
        ):
            fail(f"production build execution evidence flashPlan[{index}] is invalid")
        image = entry.get("image")
        receipt = receipts.get(receipt_name)
        if (
            not isinstance(image, dict)
            or set(image) != {"name", "sha256", "size"}
            or not _strict_equal(image.get("name"), image_name)
            or not isinstance(receipt, dict)
        ):
            fail(
                f"production build execution evidence flashPlan[{index}].image "
                "is invalid"
            )
        image_size = _require_uint(
            image.get("size"),
            64,
            f"build evidence executionEvidence.flashPlan[{index}].image.size",
            nonzero=True,
        )
        image_sha256 = _require_sha256_hex(
            image.get("sha256"),
            f"build evidence executionEvidence.flashPlan[{index}].image.sha256",
        )
        if (
            not _strict_equal(image_size, receipt.get("size"))
            or not _strict_equal(image_sha256, receipt.get("sha256"))
        ):
            fail(
                f"production build execution evidence flashPlan[{index}] differs "
                "from the published artifact"
            )
    return value


def _validate_embedded_build_context(
    build: dict[str, object], artifacts: dict[str, object]
) -> None:
    context = build.get("buildContext")
    if not isinstance(context, dict) or set(context) != BUILD_CONTEXT_KEYS:
        fail("production build evidence buildContext key allowlist mismatch")
    if (
        not _is_plain_int(context.get("schema"))
        or context["schema"] != BUILD_CONTEXT_SCHEMA
        or context.get("producerVersion") != BUILD_EVIDENCE_PRODUCER
        or context.get("buildRootPolicy") != build.get("buildRootPolicy")
        or not _strict_equal(context.get("invocation"), build.get("invocation"))
        or not _strict_equal(context.get("source"), build.get("source"))
        or not _strict_equal(context.get("toolchain"), build.get("toolchain"))
    ):
        fail("production build evidence buildContext differs from top-level evidence")
    identity_keys = {"device", "inode", "pathSha256"}
    for name in ("buildRoot", "buildWorkspace", "sourceSnapshot"):
        identity = context.get(name)
        if not isinstance(identity, dict) or set(identity) != identity_keys:
            fail(f"production build evidence buildContext.{name} is invalid")
        _require_uint(
            identity.get("device"),
            64,
            f"build evidence buildContext.{name}.device",
        )
        _require_uint(
            identity.get("inode"),
            64,
            f"build evidence buildContext.{name}.inode",
            nonzero=True,
        )
        _require_sha256_hex(
            identity.get("pathSha256"),
            f"build evidence buildContext.{name}.pathSha256",
        )
    artifact = artifacts.get("buildContext")
    encoded = canonical_json(context)
    if (
        not isinstance(artifact, dict)
        or artifact.get("size") != len(encoded)
        or artifact.get("sha256") != sha256_bytes(encoded)
    ):
        fail("production build evidence buildContext artifact binding is invalid")


def _public_key_spki_sha256(public_key: ec.EllipticCurvePublicKey) -> str:
    return sha256_bytes(
        public_key.public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def _load_p256_public_key(
    path: Path | None, label: str
) -> tuple[ec.EllipticCurvePublicKey, str]:
    if path is None:
        fail(f"{label} is required")
    _, encoded = _read_integrity_file(
        path, label, maximum=64 * 1024
    )
    try:
        public_key = serialization.load_pem_public_key(encoded)
    except ValueError as error:
        fail(f"{label} is invalid: {error}")
    if not isinstance(public_key, ec.EllipticCurvePublicKey) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        fail(f"{label} must be ECDSA P-256")
    return public_key, _public_key_spki_sha256(public_key)


def _load_trusted_builder_authority_public_key(
    path: Path | None,
) -> tuple[ec.EllipticCurvePublicKey, str]:
    return _load_p256_public_key(path, "trusted-builder authority public key")


def _trusted_builder_authority_policy_tbs_record(
    approved_builder_authority_public_key_spki_sha256: str,
    approved_builder_image_digest: str,
    policy_generation: int,
) -> dict[str, object]:
    approved_fingerprint = _require_sha256_hex(
        approved_builder_authority_public_key_spki_sha256,
        "approved trusted-builder authority SPKI",
    )
    if (
        not isinstance(approved_builder_image_digest, str)
        or not approved_builder_image_digest.startswith("sha256:")
        or len(approved_builder_image_digest) != 71
    ):
        fail("approved trusted-builder image must be an exact sha256: digest")
    _require_sha256_hex(
        approved_builder_image_digest[7:], "approved trusted-builder image"
    )
    generation = _require_uint(
        policy_generation,
        64,
        "trusted-builder authority policy generation",
        nonzero=True,
    )
    return {
        "approvedBuilderAuthorityPublicKeySpkiSha256": approved_fingerprint,
        "approvedBuilderImageDigest": approved_builder_image_digest,
        "executionPolicy": TOOLCHAIN_POLICY_HERMETIC,
        "policyGeneration": generation,
        "productIdHex": PRODUCT_ID.hex(),
        "releaseClass": "production",
        "schema": TRUSTED_BUILDER_AUTHORITY_POLICY_SCHEMA,
    }


def sign_trusted_builder_authority_policy(
    approved_builder_authority_public_key: ec.EllipticCurvePublicKey,
    approved_builder_image_digest: str,
    private_key: ec.EllipticCurvePrivateKey,
    public_key: ec.EllipticCurvePublicKey,
    *,
    policy_generation: int = 1,
) -> bytes:
    """Create an OTA-authority-signed offline builder authorization policy."""

    if (
        not isinstance(approved_builder_authority_public_key.curve, ec.SECP256R1)
        or not isinstance(private_key.curve, ec.SECP256R1)
        or not isinstance(public_key.curve, ec.SECP256R1)
    ):
        fail("trusted-builder policy keys must be ECDSA P-256")
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        fail("trusted-builder policy private key does not match its authority key")
    builder_fingerprint = _public_key_spki_sha256(
        approved_builder_authority_public_key
    )
    policy_authority_fingerprint = _public_key_spki_sha256(public_key)
    if builder_fingerprint == policy_authority_fingerprint:
        fail("trusted-builder and policy authorities must use distinct keys")
    tbs_record = _trusted_builder_authority_policy_tbs_record(
        builder_fingerprint,
        approved_builder_image_digest,
        policy_generation,
    )
    tbs = canonical_json(tbs_record)
    der = private_key.sign(
        TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN + b"\x00" + tbs,
        ec.ECDSA(hashes.SHA256()),
    )
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    encoded = canonical_json(
        {
            "policyAuthorityPublicKeySpkiSha256": policy_authority_fingerprint,
            "schema": TRUSTED_BUILDER_AUTHORITY_POLICY_SCHEMA,
            "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
            "signatureDomain": TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN.decode(
                "ascii"
            ),
            "signatureHex": signature.hex(),
            "tbs": tbs_record,
        }
    )
    _parse_trusted_builder_authority_policy(encoded, public_key)
    return encoded


def _parse_trusted_builder_authority_policy(
    encoded: bytes,
    policy_authority_public_key: ec.EllipticCurvePublicKey,
) -> TrustedBuilderAuthorityPolicy:
    record = _decode_json_object(encoded, "trusted-builder authority policy")
    if canonical_json(record) != encoded:
        fail("trusted-builder authority policy must be canonical JSON")
    if set(record) != {
        "policyAuthorityPublicKeySpkiSha256",
        "schema",
        "signatureAlgorithm",
        "signatureDomain",
        "signatureHex",
        "tbs",
    }:
        fail("trusted-builder authority policy key allowlist mismatch")
    policy_authority_fingerprint = _public_key_spki_sha256(
        policy_authority_public_key
    )
    if (
        not _is_plain_int(record.get("schema"))
        or record["schema"] != TRUSTED_BUILDER_AUTHORITY_POLICY_SCHEMA
        or record.get("policyAuthorityPublicKeySpkiSha256")
        != policy_authority_fingerprint
        or record.get("signatureAlgorithm")
        != "ECDSA P-256 SHA-256 raw low-S"
        or record.get("signatureDomain")
        != TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN.decode("ascii")
    ):
        fail("trusted-builder authority policy signer or signature policy is invalid")
    tbs = record.get("tbs")
    if not isinstance(tbs, dict) or set(tbs) != {
        "approvedBuilderAuthorityPublicKeySpkiSha256",
        "approvedBuilderImageDigest",
        "executionPolicy",
        "policyGeneration",
        "productIdHex",
        "releaseClass",
        "schema",
    }:
        fail("trusted-builder authority policy TBS key allowlist mismatch")
    expected_tbs = _trusted_builder_authority_policy_tbs_record(
        tbs.get("approvedBuilderAuthorityPublicKeySpkiSha256"),
        tbs.get("approvedBuilderImageDigest"),
        tbs.get("policyGeneration"),
    )
    if not _strict_equal(tbs, expected_tbs):
        fail("trusted-builder authority policy TBS is invalid")
    signature_hex = record.get("signatureHex")
    if (
        not isinstance(signature_hex, str)
        or len(signature_hex) != 128
        or any(character not in "0123456789abcdef" for character in signature_hex)
    ):
        fail("trusted-builder authority policy signature must be 64-byte lowercase hex")
    signature = bytes.fromhex(signature_hex)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("trusted-builder authority policy signature must be canonical raw P-256 low-S")
    tbs_bytes = canonical_json(expected_tbs)
    try:
        policy_authority_public_key.verify(
            encode_dss_signature(r, s),
            TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN + b"\x00" + tbs_bytes,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("trusted-builder authority policy signature verification failed")
    return TrustedBuilderAuthorityPolicy(
        value=encoded,
        sha256=sha256_bytes(encoded),
        record=record,
        approved_builder_authority_public_key_spki_sha256=str(
            expected_tbs["approvedBuilderAuthorityPublicKeySpkiSha256"]
        ),
        approved_builder_image_digest=str(
            expected_tbs["approvedBuilderImageDigest"]
        ),
        policy_authority_public_key_spki_sha256=policy_authority_fingerprint,
    )


def _trusted_builder_attestation_tbs_record(
    evidence: dict[str, object],
    evidence_sha256: str,
    authority_public_key_spki_sha256: str,
) -> dict[str, object]:
    """Return the exact, independently signed production-build authority TBS."""

    source = evidence["source"]
    toolchain = evidence["toolchain"]
    execution = evidence["executionEvidence"]
    firmware = evidence["firmware"]
    artifacts = evidence["artifacts"]
    generated_inputs = evidence["generatedInputs"]
    invocation = evidence["invocation"]
    if not all(
        isinstance(item, dict)
        for item in (
            source,
            toolchain,
            execution,
            firmware,
            artifacts,
            generated_inputs,
            invocation,
        )
    ):
        fail("trusted-builder attestation source build evidence is malformed")
    return {
        "actionPlanSetSha256": execution["actionPlanSetSha256"],
        "artifactsSha256": sha256_bytes(canonical_json(artifacts)),
        "authorityPublicKeySpkiSha256": authority_public_key_spki_sha256,
        "buildEvidenceSha256": evidence_sha256,
        "buildInventorySha256": execution["buildInventorySha256"],
        "buildRootPolicy": evidence["buildRootPolicy"],
        "builderImageDigest": toolchain["builderImageDigest"],
        "environment": evidence["environment"],
        "executionPolicy": toolchain["executionPolicy"],
        "firmwareSha256": firmware["sha256"],
        "firmwareSize": firmware["size"],
        "generatedInputsSha256": sha256_bytes(canonical_json(generated_inputs)),
        "graphSha256": execution["graphSha256"],
        "inputManifestSha256": source["inputManifestSha256"],
        "invocationNonce": invocation["nonce"],
        "outputManifestSha256": execution["outputManifestSha256"],
        "phaseChainSha256": execution["phaseChainSha256"],
        "phaseReceiptSha256": execution["phaseReceiptSha256"],
        "releaseSpecSha256": evidence["releaseSpecSha256"],
        "schema": TRUSTED_BUILDER_ATTESTATION_SCHEMA,
        "sourceDirtyTreeSha256": source["dirtyTreeSha256"],
        "sourceDateEpoch": source["sourceDateEpoch"],
        "sourceGitHead": source["gitHead"],
        "terminalMarkerSha256": execution["terminalMarkerSha256"],
        "traceChainSha256": execution["traceChainSha256"],
        "traceSha256": execution["traceSha256"],
    }


def trusted_builder_attestation_tbs(
    build_evidence: bytes,
    authority_public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    """Form the canonical TBS consumed by an external trusted-builder signer."""

    evidence = _decode_json_object(build_evidence, "production build evidence")
    if canonical_json(evidence) != build_evidence:
        fail("production build evidence must be canonical JSON")
    if not isinstance(authority_public_key.curve, ec.SECP256R1):
        fail("trusted-builder authority public key must be ECDSA P-256")
    return canonical_json(
        _trusted_builder_attestation_tbs_record(
            evidence,
            sha256_bytes(build_evidence),
            _public_key_spki_sha256(authority_public_key),
        )
    )


def sign_trusted_builder_attestation(
    build_evidence: bytes,
    private_key: ec.EllipticCurvePrivateKey,
    public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    """Create the detached sidecar; production callers keep the key external."""

    if not isinstance(private_key.curve, ec.SECP256R1) or not isinstance(
        public_key.curve, ec.SECP256R1
    ):
        fail("trusted-builder attestation keys must be ECDSA P-256")
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        fail("trusted-builder private key does not match the supplied authority key")
    tbs = trusted_builder_attestation_tbs(build_evidence, public_key)
    der = private_key.sign(
        TRUSTED_BUILDER_ATTESTATION_DOMAIN + b"\x00" + tbs,
        ec.ECDSA(hashes.SHA256()),
    )
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    authority_fingerprint = _public_key_spki_sha256(public_key)
    sidecar = canonical_json(
        {
            "authorityPublicKeySpkiSha256": authority_fingerprint,
            "schema": TRUSTED_BUILDER_ATTESTATION_SCHEMA,
            "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
            "signatureDomain": TRUSTED_BUILDER_ATTESTATION_DOMAIN.decode("ascii"),
            "signatureHex": signature.hex(),
            "tbs": _decode_json_object(tbs, "trusted-builder attestation TBS"),
        }
    )
    _parse_trusted_builder_attestation(
        sidecar, build_evidence, _decode_json_object(build_evidence, "build evidence"), public_key
    )
    return sidecar


def _parse_trusted_builder_attestation(
    encoded: bytes,
    build_evidence: bytes,
    evidence_record: dict[str, object],
    authority_public_key: ec.EllipticCurvePublicKey,
) -> TrustedBuilderAttestation:
    record = _decode_json_object(encoded, "trusted-builder attestation")
    if canonical_json(record) != encoded:
        fail("trusted-builder attestation must be canonical JSON")
    if set(record) != {
        "authorityPublicKeySpkiSha256",
        "schema",
        "signatureAlgorithm",
        "signatureDomain",
        "signatureHex",
        "tbs",
    }:
        fail("trusted-builder attestation key allowlist mismatch")
    authority_fingerprint = _public_key_spki_sha256(authority_public_key)
    if (
        not _is_plain_int(record.get("schema"))
        or record["schema"] != TRUSTED_BUILDER_ATTESTATION_SCHEMA
        or record.get("signatureAlgorithm")
        != "ECDSA P-256 SHA-256 raw low-S"
        or record.get("signatureDomain")
        != TRUSTED_BUILDER_ATTESTATION_DOMAIN.decode("ascii")
        or record.get("authorityPublicKeySpkiSha256") != authority_fingerprint
    ):
        fail("trusted-builder attestation authority or signature policy is invalid")
    expected_tbs_record = _trusted_builder_attestation_tbs_record(
        evidence_record, sha256_bytes(build_evidence), authority_fingerprint
    )
    if not _strict_equal(record.get("tbs"), expected_tbs_record):
        fail("trusted-builder attestation does not bind the exact build evidence")
    signature_hex = record.get("signatureHex")
    if (
        not isinstance(signature_hex, str)
        or len(signature_hex) != 128
        or any(character not in "0123456789abcdef" for character in signature_hex)
    ):
        fail("trusted-builder attestation signature must be 64-byte lowercase hex")
    signature = bytes.fromhex(signature_hex)
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("trusted-builder attestation signature must be canonical raw P-256 low-S")
    tbs = canonical_json(expected_tbs_record)
    try:
        authority_public_key.verify(
            encode_dss_signature(r, s),
            TRUSTED_BUILDER_ATTESTATION_DOMAIN + b"\x00" + tbs,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("trusted-builder attestation signature verification failed")
    return TrustedBuilderAttestation(
        value=encoded,
        sha256=sha256_bytes(encoded),
        record=record,
        tbs=tbs,
        authority_public_key_spki_sha256=authority_fingerprint,
    )


def _parse_build_evidence_bytes(
    encoded: bytes,
    spec: ReleaseSpec,
    spec_sha256: str,
    *,
    allow_preproduction: bool = False,
    trusted_builder_attestation_bytes: bytes | None = None,
    trusted_builder_authority_public_key: ec.EllipticCurvePublicKey | None = None,
    trusted_builder_authority_policy: TrustedBuilderAuthorityPolicy | None = None,
) -> ProductionBuildEvidence:
    value = _decode_json_object(encoded, "production build evidence")
    if canonical_json(value) != encoded:
        fail("production build evidence must be canonical JSON")
    if set(value) != {
        "artifacts",
        "artifactPrivacy",
        "buildContext",
        "buildRootPolicy",
        "executionEvidence",
        "descriptor",
        "descriptorSha256",
        "environment",
        "externallySecureBootSigned",
        "factoryIdentityAuthority",
        "factoryPolicy",
        "firmware",
        "generatedInputs",
        "invocation",
        "memoryBudget",
        "productTrustAnchor",
        "releaseSpecSha256",
        "roleIsolation",
        "schema",
        "source",
        "toolchain",
    }:
        fail("production build evidence key allowlist mismatch")
    if not _is_plain_int(value.get("schema")) or value["schema"] != BUILD_EVIDENCE_SCHEMA:
        fail("production build evidence schema is invalid")
    if not _strict_equal(value.get("environment"), spec.environment):
        fail("production build evidence environment does not match the release spec")
    if value.get("externallySecureBootSigned") is not False:
        fail("production build evidence must describe the unsigned build artifact")
    if not _strict_equal(value.get("factoryPolicy"), factory_policy_record()):
        fail("production build evidence factory lifecycle policy is invalid")
    if not _strict_equal(value.get("artifactPrivacy"), artifact_privacy_record()):
        fail("production build evidence artifact privacy policy is invalid")
    build_root_policy = value.get("buildRootPolicy")
    if not isinstance(build_root_policy, str) or build_root_policy not in BUILD_ROOT_POLICIES:
        fail("production build evidence build-root policy is invalid")
    if (
        build_root_policy == BUILD_ROOT_POLICY_WORKING_TREE
        and not allow_preproduction
    ):
        fail(
            "working-tree build evidence is preproduction-only; clean-git evidence is required"
        )
    if _require_sha256_hex(
        value.get("releaseSpecSha256"), "build evidence releaseSpecSha256"
    ) != spec_sha256:
        fail("production build evidence release-spec digest mismatch")

    memory_budget = _validate_build_memory_budget(value.get("memoryBudget"))
    role_isolation = _validate_build_role_isolation(
        value.get("roleIsolation"), spec.image_role
    )

    firmware = value.get("firmware")
    if not isinstance(firmware, dict) or set(firmware) != {
        "appSecureVersion",
        "sha256",
        "size",
    }:
        fail("production build evidence firmware record is invalid")
    firmware_size = _require_uint(
        firmware.get("size"), 32, "build evidence firmware.size", nonzero=True
    )
    if firmware_size > MAX_IMAGE_BYTES:
        fail("production build evidence firmware.size exceeds the application partition")
    firmware_sha256 = _require_sha256_hex(
        firmware.get("sha256"), "build evidence firmware.sha256"
    )
    app_secure_version = _require_uint(
        firmware.get("appSecureVersion"),
        32,
        "build evidence firmware.appSecureVersion",
        nonzero=True,
    )
    if app_secure_version != spec.secure_version:
        fail("production build evidence app secure version does not match the release spec")

    descriptor = value.get("descriptor")
    expected_descriptor = spec.contract_json().copy()
    expected_descriptor.pop("environment")
    if not isinstance(descriptor, dict) or not _strict_equal(
        descriptor, expected_descriptor
    ):
        fail("production build evidence RLIC descriptor does not match the release spec")
    descriptor_sha256 = _require_sha256_hex(
        value.get("descriptorSha256"), "build evidence descriptorSha256"
    )

    try:
        factory_identity_authority = factory_identity_authority_from_record(
            value.get("factoryIdentityAuthority")
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    if factory_identity_authority != spec.factory_identity_authority:
        fail("production build evidence factory identity authority differs from release spec")

    trust_record = value.get("productTrustAnchor")
    if not isinstance(trust_record, dict) or set(trust_record) != {
        "certificateDerHex",
        "certificateSha256",
        "descriptorSha256",
        "descriptorSize",
        "evidenceSha256",
        "spkiSha256",
        "trustedTimePolicy",
    }:
        fail("production build evidence product trust-anchor record is invalid")
    try:
        product_trust_anchor = product_trust_anchor_from_record(
            {
                key: trust_record[key]
                for key in (
                    "certificateDerHex",
                    "certificateSha256",
                    "evidenceSha256",
                    "spkiSha256",
                    "trustedTimePolicy",
                )
            }
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    if product_trust_anchor != spec.product_trust_anchor:
        fail("production build evidence product trust anchor differs from release spec")
    product_trust_anchor_descriptor_sha256 = _require_sha256_hex(
        trust_record.get("descriptorSha256"),
        "build evidence productTrustAnchor.descriptorSha256",
    )
    product_trust_anchor_descriptor_size = _require_uint(
        trust_record.get("descriptorSize"),
        32,
        "build evidence productTrustAnchor.descriptorSize",
        nonzero=True,
    )
    expected_trust_descriptor = product_trust_anchor.descriptor()
    if (
        product_trust_anchor_descriptor_size != len(expected_trust_descriptor)
        or product_trust_anchor_descriptor_sha256
        != sha256_bytes(expected_trust_descriptor)
    ):
        fail("production build evidence product trust-anchor descriptor is inconsistent")

    generated = value.get("generatedInputs")
    if not isinstance(generated, dict) or set(generated) != {
        "platformioSha256",
        "productTrustAnchorHeaderSha256",
        "sdkconfigSha256",
    }:
        fail("production build evidence generated-input record is invalid")
    _require_sha256_hex(
        generated.get("platformioSha256"),
        "build evidence generatedInputs.platformioSha256",
    )
    generated_trust_header_sha256 = _require_sha256_hex(
        generated.get("productTrustAnchorHeaderSha256"),
        "build evidence generatedInputs.productTrustAnchorHeaderSha256",
    )
    expected_generated_trust_header = generated_product_trust_anchor_header(
        spec.product_trust_anchor, spec.factory_identity_authority
    )
    if generated_trust_header_sha256 != sha256_bytes(
        expected_generated_trust_header
    ):
        fail("build evidence generated trust header does not match release authorities")
    _require_sha256_hex(
        generated.get("sdkconfigSha256"),
        "build evidence generatedInputs.sdkconfigSha256",
    )

    artifacts = value.get("artifacts")
    if not isinstance(artifacts, dict) or set(artifacts) != {
        "bootApp0",
        "bootloader",
        "bootloaderElf",
        "bootloaderMap",
        "buildContext",
        "buildNinja",
        "compileCommands",
        "elf",
        "map",
        "partitions",
    }:
        fail("production build evidence artifact allowlist is invalid")
    for artifact_name in (
        "bootApp0",
        "bootloader",
        "bootloaderElf",
        "bootloaderMap",
        "buildContext",
        "buildNinja",
        "compileCommands",
        "elf",
        "map",
        "partitions",
    ):
        artifact = artifacts.get(artifact_name)
        if not isinstance(artifact, dict) or set(artifact) != {"sha256", "size"}:
            fail(f"production build evidence {artifact_name} artifact is invalid")
        _require_uint(
            artifact.get("size"),
            64,
            f"build evidence artifacts.{artifact_name}.size",
            nonzero=True,
        )
        _require_sha256_hex(
            artifact.get("sha256"),
            f"build evidence artifacts.{artifact_name}.sha256",
        )

    invocation = value.get("invocation")
    if not isinstance(invocation, dict) or set(invocation) != {
        "nonce",
        "producerVersion",
        "startedAtUtc",
    }:
        fail("production build evidence invocation record is invalid")
    nonce = invocation.get("nonce")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        fail("production build evidence invocation nonce must be 32-byte lowercase hex")
    if not _strict_equal(invocation.get("producerVersion"), BUILD_EVIDENCE_PRODUCER):
        fail("production build evidence producer version is invalid")
    _require_build_timestamp(invocation.get("startedAtUtc"))

    source = value.get("source")
    if not isinstance(source, dict) or set(source) != {
        "dirtyTreeSha256",
        "gitHead",
        "inputManifestSha256",
        "sourceDateEpoch",
    }:
        fail("production build evidence source record is invalid")
    git_head = source.get("gitHead")
    if (
        not isinstance(git_head, str)
        or len(git_head) not in (40, 64)
        or any(character not in "0123456789abcdef" for character in git_head)
    ):
        fail("production build evidence source.gitHead is invalid")
    _require_sha256_hex(
        source.get("dirtyTreeSha256"), "build evidence source.dirtyTreeSha256"
    )
    _require_sha256_hex(
        source.get("inputManifestSha256"),
        "build evidence source.inputManifestSha256",
    )
    source_date_epoch = source.get("sourceDateEpoch")
    if (
        not isinstance(source_date_epoch, str)
        or re.fullmatch(r"[1-9][0-9]{0,11}", source_date_epoch) is None
    ):
        fail("build evidence source.sourceDateEpoch is invalid")

    toolchain = value.get("toolchain")
    if not isinstance(toolchain, dict) or set(toolchain) != {
        "builderImageDigest",
        "executionPolicy",
        "packageLockSha256",
        "platformioVersion",
        "pythonVersion",
        "resolvedPackagesSha256",
    }:
        fail("production build evidence toolchain record is invalid")
    toolchain_execution_policy = toolchain.get("executionPolicy")
    if (
        not isinstance(toolchain_execution_policy, str)
        or toolchain_execution_policy not in TOOLCHAIN_POLICIES
    ):
        fail("production build evidence toolchain execution policy is invalid")
    builder_image_digest = toolchain.get("builderImageDigest")
    if toolchain_execution_policy == TOOLCHAIN_POLICY_LOCAL_AUDIT:
        if builder_image_digest != TOOLCHAIN_LOCAL_BUILDER_IMAGE:
            fail("local build evidence must not claim a hermetic builder image")
    elif (
        not isinstance(builder_image_digest, str)
        or not builder_image_digest.startswith("sha256:")
        or len(builder_image_digest) != 71
        or any(
            character not in "0123456789abcdef"
            for character in builder_image_digest[7:]
        )
    ):
        fail(
            "hermetic production build evidence requires an authenticated "
            "builder image SHA-256 digest"
        )
    _require_build_version(
        toolchain.get("platformioVersion"),
        "build evidence toolchain.platformioVersion",
    )
    _require_build_version(
        toolchain.get("pythonVersion"),
        "build evidence toolchain.pythonVersion",
    )
    _require_sha256_hex(
        toolchain.get("packageLockSha256"),
        "build evidence toolchain.packageLockSha256",
    )
    _require_sha256_hex(
        toolchain.get("resolvedPackagesSha256"),
        "build evidence toolchain.resolvedPackagesSha256",
    )
    _validate_embedded_build_context(value, artifacts)
    execution_evidence = _validate_build_execution_evidence(
        value.get("executionEvidence"), artifacts, firmware, spec.image_role
    )
    execution_policy = execution_evidence.get("localEvidencePolicy")
    production_signable = execution_evidence.get("productionSignable")
    trusted_builder_attestation: TrustedBuilderAttestation | None = None
    if toolchain_execution_policy == TOOLCHAIN_POLICY_LOCAL_AUDIT:
        if (
            builder_image_digest != TOOLCHAIN_LOCAL_BUILDER_IMAGE
            or execution_policy != "owner-controlled-preproduction-nonsignable"
            or production_signable is not False
        ):
            fail(
                "owner-controlled execution evidence requires the local owner-cache "
                "toolchain policy and non-applicable builder image"
            )
        if (
            trusted_builder_attestation_bytes is not None
            or trusted_builder_authority_public_key is not None
            or trusted_builder_authority_policy is not None
        ):
            fail(
                "trusted-builder attestation cannot promote owner-controlled "
                "preproduction evidence"
            )
        if not allow_preproduction:
            fail(
                "owner-controlled execution evidence is preproduction-only and cannot "
                "be consumed as production-final evidence"
            )
    else:
        if (
            execution_policy != TRUSTED_EXECUTION_EVIDENCE_POLICY
            or production_signable is not True
            or build_root_policy != BUILD_ROOT_POLICY_CLEAN
        ):
            fail(
                "hermetic production evidence requires clean-git, trusted-builder "
                "execution policy and productionSignable=true"
            )
        if (
            trusted_builder_attestation_bytes is None
            or trusted_builder_authority_public_key is None
            or trusted_builder_authority_policy is None
        ):
            fail(
                "hermetic production evidence requires a detached trusted-builder "
                "attestation, external authority key, and signed authority policy"
            )
        approved_fingerprint = (
            trusted_builder_authority_policy
            .approved_builder_authority_public_key_spki_sha256
        )
        if (
            _public_key_spki_sha256(trusted_builder_authority_public_key)
            != approved_fingerprint
        ):
            fail(
                "trusted-builder authority key is not the independently approved SPKI"
            )
        if builder_image_digest != (
            trusted_builder_authority_policy.approved_builder_image_digest
        ):
            fail("trusted-builder image is not approved by the signed authority policy")
        trusted_builder_attestation = _parse_trusted_builder_attestation(
            trusted_builder_attestation_bytes,
            encoded,
            value,
            trusted_builder_authority_public_key,
        )
    return ProductionBuildEvidence(
        value=encoded,
        sha256=sha256_bytes(encoded),
        record=value,
        firmware_size=firmware_size,
        firmware_sha256=firmware_sha256,
        app_secure_version=app_secure_version,
        descriptor=descriptor,
        descriptor_sha256=descriptor_sha256,
        factory_identity_authority=factory_identity_authority,
        product_trust_anchor=product_trust_anchor,
        product_trust_anchor_descriptor_sha256=product_trust_anchor_descriptor_sha256,
        product_trust_anchor_descriptor_size=product_trust_anchor_descriptor_size,
        build_root_policy=build_root_policy,
        toolchain_execution_policy=toolchain_execution_policy,
        execution_evidence=execution_evidence,
        memory_budget=memory_budget,
        role_isolation=role_isolation,
        trusted_builder_attestation=trusted_builder_attestation,
        trusted_builder_authority_policy=trusted_builder_authority_policy,
    )


def load_build_evidence(
    path: Path | None,
    spec: ReleaseSpec,
    spec_sha256: str,
    *,
    allow_preproduction: bool = False,
    trusted_builder_attestation_path: Path | None = None,
    trusted_builder_authority_public_key_path: Path | None = None,
    trusted_builder_authority_policy_path: Path | None = None,
    trusted_builder_policy_authority_public_key_path: Path | None = None,
) -> ProductionBuildEvidence:
    """Load evidence under an independently pinned policy-signing authority.

    Production entry points pass the already configured OTA authority as the
    policy verifier.  Other callers must provide an equivalently pinned key;
    a request-controlled policy key is not a production trust source.
    Policy-generation retirement remains an offline OTA/HSM policy decision.
    """
    if path is None:
        fail("canonical production build evidence is required")
    _, _, encoded = _load_json(
        path, "production build evidence", maximum=128 * 1024
    )
    attestation_bytes: bytes | None = None
    authority_public_key: ec.EllipticCurvePublicKey | None = None
    authority_policy: TrustedBuilderAuthorityPolicy | None = None
    if (
        trusted_builder_attestation_path is not None
        or trusted_builder_authority_public_key_path is not None
        or trusted_builder_authority_policy_path is not None
    ):
        if (
            trusted_builder_attestation_path is None
            or trusted_builder_authority_public_key_path is None
            or trusted_builder_authority_policy_path is None
            or trusted_builder_policy_authority_public_key_path is None
        ):
            fail(
                "trusted-builder attestation, builder key, signed authority policy, "
                "and independently pinned policy-authority key are required together"
            )
        _, attestation_bytes = _read_integrity_file(
            trusted_builder_attestation_path,
            "trusted-builder attestation",
            maximum=16 * 1024,
        )
        authority_public_key, _ = _load_trusted_builder_authority_public_key(
            trusted_builder_authority_public_key_path
        )
        policy_authority_public_key, policy_authority_fingerprint = (
            _load_p256_public_key(
                trusted_builder_policy_authority_public_key_path,
                "trusted-builder policy authority public key",
            )
        )
        if (
            authority_public_key is not None
            and _public_key_spki_sha256(authority_public_key)
            == policy_authority_fingerprint
        ):
            fail("trusted-builder and policy authorities must use distinct keys")
        _, policy_bytes = _read_integrity_file(
            trusted_builder_authority_policy_path,
            "trusted-builder authority policy",
            maximum=16 * 1024,
        )
        authority_policy = _parse_trusted_builder_authority_policy(
            policy_bytes, policy_authority_public_key
        )
    return _parse_build_evidence_bytes(
        encoded,
        spec,
        spec_sha256,
        allow_preproduction=allow_preproduction,
        trusted_builder_attestation_bytes=attestation_bytes,
        trusted_builder_authority_public_key=authority_public_key,
        trusted_builder_authority_policy=authority_policy,
    )


def _build_evidence_matches_image(
    evidence: ProductionBuildEvidence,
    *,
    unsigned_size: int,
    unsigned_sha256: str,
    app_secure_version: int,
    descriptor: dict[str, object],
    descriptor_sha256: str,
    product_trust_anchor: ProductTrustAnchor,
    product_trust_anchor_descriptor_sha256: str,
    product_trust_anchor_descriptor_size: int,
) -> None:
    if (
        evidence.firmware_size != unsigned_size
        or evidence.firmware_sha256 != unsigned_sha256
        or evidence.app_secure_version != app_secure_version
        or not _strict_equal(evidence.descriptor, descriptor)
        or evidence.descriptor_sha256 != descriptor_sha256
        or evidence.product_trust_anchor != product_trust_anchor
        or evidence.product_trust_anchor_descriptor_sha256
        != product_trust_anchor_descriptor_sha256
        or evidence.product_trust_anchor_descriptor_size
        != product_trust_anchor_descriptor_size
    ):
        fail("production build evidence does not match the exact unsigned image")


def _load_public_keys(
    secure_boot_public_path: Path, ota_public_path: Path
) -> tuple[Path, rsa.RSAPublicKey, str, Path, ec.EllipticCurvePublicKey, str]:
    secure_path, secure_encoded = _read_integrity_file(
        secure_boot_public_path, "Secure Boot public key", maximum=64 * 1024
    )
    ota_path, ota_encoded = _read_integrity_file(
        ota_public_path, "OTA public key", maximum=64 * 1024
    )
    try:
        secure_key = serialization.load_pem_public_key(secure_encoded)
        ota_key = serialization.load_pem_public_key(ota_encoded)
    except ValueError as error:
        fail(f"public key is invalid: {error}")
    if not isinstance(secure_key, rsa.RSAPublicKey) or secure_key.key_size != 3072:
        fail("Secure Boot v2 public key must be RSA-3072")
    if not isinstance(ota_key, ec.EllipticCurvePublicKey) or not isinstance(
        ota_key.curve, ec.SECP256R1
    ):
        fail("OTA public key must be ECDSA P-256")
    secure_der = secure_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    ota_der = ota_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return (
        secure_path,
        secure_key,
        sha256_bytes(secure_der),
        ota_path,
        ota_key,
        sha256_bytes(ota_der),
    )


def _read_password(path: Path, label: str) -> bytes:
    _, encoded = _read_integrity_file(
        path, label, maximum=4096, private=True, outside_repository=True
    )
    password = encoded.rstrip(b"\r\n")
    if not password or len(password) > 1024:
        fail(f"{label} must contain 1..1024 bytes")
    return password


def load_private_key(path: Path, password_path: Path, kind: str) -> object:
    _, encoded = _read_integrity_file(
        path,
        f"{kind} private key",
        maximum=64 * 1024,
        private=True,
        outside_repository=True,
    )
    password = _read_password(password_path, f"{kind} password file")
    try:
        key = serialization.load_pem_private_key(encoded, password=password)
    except (TypeError, ValueError) as error:
        fail(f"{kind} private key must be a valid encrypted PEM: {error}")
    if kind == "Secure Boot":
        if not isinstance(key, rsa.RSAPrivateKey) or key.key_size != 3072:
            fail("Secure Boot private key must be RSA-3072")
    elif not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
        key.curve, ec.SECP256R1
    ):
        fail("OTA private key must be ECDSA P-256")
    return key


def _sbv2_rsa_key_fields(public_key: rsa.RSAPublicKey) -> bytes:
    """Encode the exact RSA primitives hashed into ESP32 Secure Boot eFuse."""

    if public_key.key_size != 3072:
        fail("Secure Boot v2 public key must be RSA-3072")
    numbers = public_key.public_numbers()
    if numbers.e <= 0 or numbers.e >= (1 << 32):
        fail("Secure Boot RSA public exponent does not fit the signature block")
    modulus = numbers.n.to_bytes(384, "little")
    rr = pow(2, public_key.key_size * 2, numbers.n).to_bytes(384, "little")
    montgomery_m = (-pow(numbers.n, -1, 1 << 32)) & 0xFFFFFFFF
    fields = modulus + struct.pack("<I", numbers.e) + rr + struct.pack("<I", montgomery_m)
    if len(fields) != 776:
        fail("internal Secure Boot RSA primitive encoding is invalid")
    return fields


def _validate_sbv2_sector(value: bytes, public_key: rsa.RSAPublicKey) -> str:
    if len(value) < 2 * SBV2_SECTOR_BYTES or len(value) % SBV2_SECTOR_BYTES != 0:
        fail("Secure Boot v2 image size must be a nonzero multiple of 4096")
    sector = value[-SBV2_SECTOR_BYTES:]
    block = sector[:SBV2_BLOCK_BYTES]
    if block[0] != SBV2_BLOCK_MAGIC or block[1] != SBV2_RSA_VERSION:
        fail("Secure Boot v2 image must contain exactly one RSA signature block")
    if block[2:4] != b"\x00\x00":
        fail("Secure Boot v2 signature-block header reserved bytes are nonzero")
    expected_crc = struct.unpack_from("<I", block, 1196)[0]
    if zlib.crc32(block[:1196]) & 0xFFFFFFFF != expected_crc:
        fail("Secure Boot v2 signature-block CRC is invalid")
    if any(block[1200:SBV2_BLOCK_BYTES]):
        fail("Secure Boot v2 signature-block reserved padding is nonzero")
    if any(byte != 0xFF for byte in sector[SBV2_BLOCK_BYTES:]):
        fail("Secure Boot v2 image contains extra signature blocks or noncanonical padding")
    image_digest = hashlib.sha256(value[:-SBV2_SECTOR_BYTES]).digest()
    if block[4:36] != image_digest:
        fail("Secure Boot v2 signature-block image digest is invalid")
    expected_key_fields = _sbv2_rsa_key_fields(public_key)
    if block[36:812] != expected_key_fields:
        fail(
            "Secure Boot v2 embedded RSA primitives do not match the approved public key"
        )
    try:
        public_key.verify(
            block[812:1196][::-1],
            image_digest,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            Prehashed(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("Secure Boot v2 RSA-PSS signature verification failed")
    return sha256_bytes(expected_key_fields)


@dataclass(frozen=True)
class SignedImageInfo:
    value: bytes
    size: int
    sha256: str
    unsigned_logical_size: int
    unsigned_logical_sha256: str
    app_secure_version: int
    descriptor: dict[str, object]
    descriptor_sha256: str
    product_trust_anchor: ProductTrustAnchor
    product_trust_anchor_descriptor_sha256: str
    product_trust_anchor_descriptor_size: int
    secure_boot_efuse_key_digest_sha256: str


def inspect_signed_image(
    image_path: Path,
    spec: ReleaseSpec,
    secure_boot_public_key: rsa.RSAPublicKey,
    espsecure: Path,
) -> SignedImageInfo:
    with tempfile.TemporaryDirectory(prefix="rangelink-sbv2-inspect-") as temporary:
        private_root = Path(temporary)
        os.chmod(private_root, 0o700)
        source = private_root / "image.sbv2.bin"
        value = _snapshot_integrity_file(
            image_path,
            source,
            "Secure Boot v2 signed application",
            maximum=MAX_IMAGE_BYTES,
        )
        key_snapshot = private_root / "secure-boot-public.pem"
        _write_exclusive(
            key_snapshot,
            secure_boot_public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
        efuse_key_digest = _validate_sbv2_sector(value, secure_boot_public_key)
        unsigned_padded = value[:-SBV2_SECTOR_BYTES]
        unsigned_info = inspect_unsigned_esp_image(unsigned_padded, allow_sbv2_padding=True)
        expected_padded_size = (
            (unsigned_info.logical_size + SBV2_SECTOR_BYTES - 1)
            // SBV2_SECTOR_BYTES
            * SBV2_SECTOR_BYTES
        )
        if len(unsigned_padded) != expected_padded_size:
            fail("Secure Boot v2 signature sector is not immediately after canonical padding")
        if unsigned_info.app_secure_version != spec.secure_version:
            fail("ESP app secure_version does not match the release spec")
        descriptor, descriptor_bytes = _find_exact_rlic_with_bytes(value)
        descriptor_matches_spec(descriptor, spec)
        try:
            product_trust_anchor, trust_descriptor = (
                find_exact_product_trust_anchor_descriptor(
                    value[: unsigned_info.logical_size]
                )
            )
        except ProductTrustAnchorError as error:
            fail(str(error))
        if product_trust_anchor != spec.product_trust_anchor:
            fail("embedded product trust anchor does not match the release spec")
        run_espsecure(
            espsecure,
            "verify-signature",
            ["--version", "2", "--keyfile", str(key_snapshot), str(source)],
        )
        signature_info = run_espsecure(espsecure, "signature-info-v2", [str(source)])
        official_digest = " ".join(
            f"{byte:02x}" for byte in bytes.fromhex(efuse_key_digest)
        )
        normalized_signature_info = signature_info.lower()
        if (
            "public key digest for block 0:" not in normalized_signature_info
            or official_digest not in normalized_signature_info
        ):
            fail("espsecure signature-info-v2 did not confirm the approved eFuse key digest")
        return SignedImageInfo(
            value=value,
            size=len(value),
            sha256=sha256_bytes(value),
            unsigned_logical_size=unsigned_info.logical_size,
            unsigned_logical_sha256=unsigned_info.logical_sha256,
            app_secure_version=unsigned_info.app_secure_version,
            descriptor=descriptor,
            descriptor_sha256=sha256_bytes(descriptor_bytes),
            product_trust_anchor=product_trust_anchor,
            product_trust_anchor_descriptor_sha256=sha256_bytes(trust_descriptor),
            product_trust_anchor_descriptor_size=len(trust_descriptor),
            secure_boot_efuse_key_digest_sha256=efuse_key_digest,
        )


def sign_sbv2_image(
    unsigned_image_path: Path,
    output_path: Path,
    spec: ReleaseSpec,
    build_evidence: ProductionBuildEvidence,
    secure_boot_private_key: rsa.RSAPrivateKey,
    secure_boot_public_key: rsa.RSAPublicKey,
    espsecure: Path,
) -> None:
    source = output_path.parent / ".unsigned-image.snapshot.bin"
    source_value = _snapshot_integrity_file(
        unsigned_image_path,
        source,
        "unsigned ESP application",
        maximum=MAX_IMAGE_BYTES,
    )
    unsigned_info = inspect_unsigned_esp_image(source_value, allow_sbv2_padding=False)
    if unsigned_info.app_secure_version != spec.secure_version:
        fail("unsigned ESP app secure_version does not match the release spec")
    descriptor, descriptor_bytes = _find_exact_rlic_with_bytes(source_value)
    descriptor_matches_spec(descriptor, spec)
    try:
        product_trust_anchor, trust_descriptor = (
            find_exact_product_trust_anchor_descriptor(source_value)
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    if product_trust_anchor != spec.product_trust_anchor:
        fail("embedded product trust anchor does not match the release spec")
    _build_evidence_matches_image(
        build_evidence,
        unsigned_size=unsigned_info.logical_size,
        unsigned_sha256=unsigned_info.logical_sha256,
        app_secure_version=unsigned_info.app_secure_version,
        descriptor=descriptor,
        descriptor_sha256=sha256_bytes(descriptor_bytes),
        product_trust_anchor=product_trust_anchor,
        product_trust_anchor_descriptor_sha256=sha256_bytes(trust_descriptor),
        product_trust_anchor_descriptor_size=len(trust_descriptor),
    )
    if (
        secure_boot_private_key.public_key().public_numbers()
        != secure_boot_public_key.public_numbers()
    ):
        fail("Secure Boot private key does not match the supplied public key")

    padded_size = (
        (len(source_value) + SBV2_SECTOR_BYTES - 1)
        // SBV2_SECTOR_BYTES
        * SBV2_SECTOR_BYTES
    )
    if padded_size + SBV2_SECTOR_BYTES > MAX_IMAGE_BYTES:
        fail("Secure Boot v2 signed image does not fit the application partition")
    padded = source_value + b"\xff" * (padded_size - len(source_value))
    image_digest = hashlib.sha256(padded).digest()
    signature = secure_boot_private_key.sign(
        image_digest,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
        Prehashed(hashes.SHA256()),
    )
    if len(signature) != 384:
        fail("Secure Boot RSA-3072 signature has an invalid length")
    block_data = (
        bytes((SBV2_BLOCK_MAGIC, SBV2_RSA_VERSION, 0, 0))
        + image_digest
        + _sbv2_rsa_key_fields(secure_boot_public_key)
        + signature[::-1]
    )
    if len(block_data) != 1196:
        fail("internal Secure Boot v2 signature-block encoding is invalid")
    block = (
        block_data
        + struct.pack("<I", zlib.crc32(block_data) & 0xFFFFFFFF)
        + b"\x00" * 16
    )
    signed_value = padded + block + b"\xff" * (SBV2_SECTOR_BYTES - len(block))
    temporary_public_key = output_path.parent / ".secure-boot-public.pem"
    try:
        _validate_sbv2_sector(signed_value, secure_boot_public_key)
        _write_exclusive(output_path, signed_value)
        _write_exclusive(
            temporary_public_key,
            secure_boot_public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ),
        )
        run_espsecure(
            espsecure,
            "verify-signature",
            ["--version", "2", "--keyfile", str(temporary_public_key), str(output_path)],
        )
    except BaseException:
        output_path.unlink(missing_ok=True)
        raise
    finally:
        temporary_public_key.unlink(missing_ok=True)
        source.unlink(missing_ok=True)


def encode_manifest_tbs(spec: ReleaseSpec, image: SignedImageInfo) -> bytes:
    if image.size == 0 or image.size > spec.partition["size"]:
        fail("signed image does not fit the target partition")
    output = bytearray(MANIFEST_TBS_BYTES)
    output[:4] = MANIFEST_MAGIC
    struct.pack_into(">H", output, 4, MANIFEST_SCHEMA)
    struct.pack_into(">H", output, 6, MANIFEST_BYTES)
    # artifact_scope [8:24] remains zero: this is a reusable product artifact.
    output[24:40] = spec.product_id
    struct.pack_into(">Q", output, 40, spec.software_version)
    struct.pack_into(">I", output, 48, spec.secure_version)
    output[52] = spec.partition["slot"]
    output[53] = 1
    output[54] = spec.image_role
    struct.pack_into(">I", output, 56, spec.partition["address"])
    struct.pack_into(">I", output, 60, spec.partition["size"])
    struct.pack_into(">I", output, 64, image.size)
    struct.pack_into(">I", output, 68, image.size)
    output[72:104] = bytes.fromhex(image.sha256)
    struct.pack_into(">H", output, 104, spec.reader_abi)
    struct.pack_into(">H", output, 106, spec.writer_schema)
    struct.pack_into(">I", output, 108, spec.readable_schema_mask)
    struct.pack_into(">H", output, 112, spec.journal_abi)
    struct.pack_into(">H", output, 114, spec.authority_abi)
    struct.pack_into(">I", output, 116, spec.feature_mask)
    return bytes(output)


def decode_manifest_tbs(value: bytes) -> dict[str, object]:
    if len(value) != MANIFEST_TBS_BYTES or value[:4] != MANIFEST_MAGIC:
        fail("OTA manifest v2 framing is invalid")
    if struct.unpack_from(">H", value, 4)[0] != MANIFEST_SCHEMA:
        fail("OTA manifest schema is unsupported")
    if struct.unpack_from(">H", value, 6)[0] != MANIFEST_BYTES:
        fail("OTA manifest encoded length is invalid")
    if any(value[8:24]) or value[53] != 1 or value[55] != 0 or any(value[120:128]):
        fail("OTA manifest scope, production profile, or reserved fields are invalid")
    slot = value[52]
    partition_name = "ota_0" if slot == 0 else "ota_1" if slot == 1 else None
    if partition_name is None:
        fail("OTA manifest partition slot is invalid")
    result: dict[str, object] = {
        "productIdHex": value[24:40].hex(),
        "softwareVersion": struct.unpack_from(">Q", value, 40)[0],
        "secureVersion": struct.unpack_from(">I", value, 48)[0],
        "targetPartition": partition_name,
        "imageRole": value[54],
        "targetPartitionAddress": struct.unpack_from(">I", value, 56)[0],
        "targetPartitionSize": struct.unpack_from(">I", value, 60)[0],
        "imageSize": struct.unpack_from(">I", value, 64)[0],
        "verifiedImageLength": struct.unpack_from(">I", value, 68)[0],
        "imageSha256": value[72:104].hex(),
        "readerAbi": struct.unpack_from(">H", value, 104)[0],
        "writerSchema": struct.unpack_from(">H", value, 106)[0],
        "readableSchemaMask": struct.unpack_from(">I", value, 108)[0],
        "journalAbi": struct.unpack_from(">H", value, 112)[0],
        "authorityAbi": struct.unpack_from(">H", value, 114)[0],
        "featureMask": struct.unpack_from(">I", value, 116)[0],
    }
    if result["productIdHex"] != PRODUCT_ID.hex():
        fail("OTA manifest product ID is invalid")
    role = result["imageRole"]
    contract = ROLE_CONTRACTS.get(role) if _is_plain_int(role) else None
    if contract is None:
        fail("OTA manifest image role is not allowed")
    for name, expected in contract.items():
        if name != "environments" and result[name] != expected:
            fail(f"OTA manifest {name} violates the image-role contract")
    partition = PARTITIONS[partition_name]
    if (
        result["targetPartitionAddress"] != partition["address"]
        or result["targetPartitionSize"] != partition["size"]
        or result["imageSize"] == 0
        or result["imageSize"] > partition["size"]
        or result["verifiedImageLength"] != result["imageSize"]
        or result["softwareVersion"] == 0
        or result["secureVersion"] == 0
    ):
        fail("OTA manifest version, image length, or partition contract is invalid")
    return result


def _signature_message(tbs: bytes) -> bytes:
    return MANIFEST_SIGNATURE_DOMAIN + tbs


def sign_manifest_tbs(
    tbs: bytes,
    private_key: ec.EllipticCurvePrivateKey,
    public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        fail("OTA private key does not match the supplied public key")
    der = private_key.sign(_signature_message(tbs), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    verify_manifest_signature(tbs, signature, public_key)
    return signature


def verify_manifest_signature(
    tbs: bytes, signature: bytes, public_key: ec.EllipticCurvePublicKey
) -> None:
    if len(signature) != 64:
        fail("OTA manifest signature must be exactly 64 raw bytes")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("OTA manifest signature must be canonical raw P-256 low-S")
    try:
        public_key.verify(
            encode_dss_signature(r, s),
            _signature_message(tbs),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("OTA manifest signature verification failed")


def _release_attestation_tbs(
    *,
    build_evidence_sha256: str,
    trusted_builder_attestation_sha256: str,
    trusted_builder_authority_public_key_spki_sha256: str,
    trusted_builder_authority_policy_sha256: str,
    image_sha256: str,
    manifest_tbs_sha256: str,
    release_spec_sha256: str,
) -> bytes:
    return canonical_json(
        {
            "buildEvidenceSha256": build_evidence_sha256,
            "factoryPolicySha256": sha256_bytes(canonical_json(factory_policy_record())),
            "imageSha256": image_sha256,
            "manifestTbsSha256": manifest_tbs_sha256,
            "releaseClass": "production",
            "releaseSpecSha256": release_spec_sha256,
            "schema": RELEASE_ATTESTATION_SCHEMA,
            "signatureDomain": RELEASE_ATTESTATION_DOMAIN.decode("ascii"),
            "trustedBuilderAttestationSha256": (
                trusted_builder_attestation_sha256
            ),
            "trustedBuilderAuthorityPublicKeySpkiSha256": (
                trusted_builder_authority_public_key_spki_sha256
            ),
            "trustedBuilderAuthorityPolicySha256": (
                trusted_builder_authority_policy_sha256
            ),
        }
    )


def sign_release_attestation(
    tbs: bytes,
    private_key: ec.EllipticCurvePrivateKey,
    public_key: ec.EllipticCurvePublicKey,
) -> bytes:
    if private_key.public_key().public_numbers() != public_key.public_numbers():
        fail("release-attestation private key does not match the supplied public key")
    der = private_key.sign(
        RELEASE_ATTESTATION_DOMAIN + tbs, ec.ECDSA(hashes.SHA256())
    )
    r, s = decode_dss_signature(der)
    if s > P256_ORDER // 2:
        s = P256_ORDER - s
    signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    verify_release_attestation(tbs, signature, public_key)
    return signature


def verify_release_attestation(
    tbs: bytes,
    signature: bytes,
    public_key: ec.EllipticCurvePublicKey,
) -> None:
    if len(signature) != 64:
        fail("release-attestation signature must be exactly 64 raw bytes")
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    if not 1 <= r < P256_ORDER or not 1 <= s <= P256_ORDER // 2:
        fail("release-attestation signature must be canonical raw P-256 low-S")
    try:
        public_key.verify(
            encode_dss_signature(r, s),
            RELEASE_ATTESTATION_DOMAIN + tbs,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        fail("release-attestation signature verification failed")


def _manifest_matches_spec_and_image(
    decoded: dict[str, object], spec: ReleaseSpec, image: SignedImageInfo
) -> None:
    expected = spec.contract_json().copy()
    expected.pop("environment")
    for name, expected_value in expected.items():
        if decoded.get(name) != expected_value:
            fail(f"OTA manifest {name} does not match release.json")
    partition = spec.partition
    checks = {
        "targetPartition": spec.target_partition_name,
        "targetPartitionAddress": partition["address"],
        "targetPartitionSize": partition["size"],
        "imageSize": image.size,
        "verifiedImageLength": image.size,
        "imageSha256": image.sha256,
    }
    for name, expected_value in checks.items():
        if decoded.get(name) != expected_value:
            fail(f"OTA manifest {name} does not match the signed image or partition")


def _safe_bundle_file(root: Path, name: str) -> Path:
    candidate = root / name
    if candidate.is_symlink():
        fail(f"bundle file {name} must not be a symlink")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        fail(f"bundle file {name} is unsafe")
    status = resolved.stat()
    if status.st_uid != os.getuid() or stat.S_IMODE(status.st_mode) & 0o077:
        fail(f"bundle file {name} must be current-user-owned with mode 600 or stricter")
    return resolved


def _release_record(
    spec: ReleaseSpec,
    spec_sha256: str,
    image: SignedImageInfo,
    build_evidence: ProductionBuildEvidence,
    manifest: bytes,
    secure_key_fingerprint: str,
    ota_key_fingerprint: str,
    release_attestation_tbs: bytes,
    release_attestation_signature: bytes,
) -> dict[str, object]:
    builder_attestation = build_evidence.trusted_builder_attestation
    builder_policy = build_evidence.trusted_builder_authority_policy
    if builder_attestation is None or builder_policy is None:
        fail("production release requires verified trusted-builder authority")
    return {
        "artifactScopeHex": "00" * 16,
        "buildEvidence": {
            "file": BUILD_EVIDENCE_FILE,
            "sha256": build_evidence.sha256,
        },
        "buildContract": spec.contract_json(),
        "factoryLifecycle": factory_policy_record(),
        "factoryIdentityAuthority": spec.factory_identity_authority.record(),
        "format": RELEASE_FORMAT,
        "image": {
            "file": "image.sbv2.bin",
            "secureBoot": "RSA-3072 Secure Boot v2",
            "secureBootEfuseKeyDigestSha256": image.secure_boot_efuse_key_digest_sha256,
            "secureBootPublicKeySpkiSha256": secure_key_fingerprint,
            "sha256": image.sha256,
            "size": image.size,
            "unsignedLogicalSha256": image.unsigned_logical_sha256,
            "unsignedLogicalSize": image.unsigned_logical_size,
        },
        "manifest": {
            "file": "manifest-v2.bin",
            "otaPublicKeySpkiSha256": ota_key_fingerprint,
            "schema": MANIFEST_SCHEMA,
            "sha256": sha256_bytes(manifest),
            "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
            "signatureDomain": MANIFEST_SIGNATURE_DOMAIN.decode("ascii"),
            "size": len(manifest),
            "tbsFile": "manifest-v2.tbs.bin",
            "tbsSha256": sha256_bytes(manifest[:MANIFEST_TBS_BYTES]),
        },
        "productTrustAnchor": {
            **spec.product_trust_anchor.record(),
            "descriptorSha256": (
                build_evidence.product_trust_anchor_descriptor_sha256
            ),
            "descriptorSize": build_evidence.product_trust_anchor_descriptor_size,
        },
        "releasePolicy": {
            "efuseFloorMutationAuthorized": False,
            "runtimeConfirmationMayMutateEfuseFloor": True,
            "secureVersionRelation": "equal",
            "sourceSecureVersion": spec.source_secure_version,
        },
        "releaseAttestation": {
            "authorityPublicKeySpkiSha256": ota_key_fingerprint,
            "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
            "signatureDomain": RELEASE_ATTESTATION_DOMAIN.decode("ascii"),
            "signatureFile": "release-attestation.sig",
            "signatureSha256": sha256_bytes(release_attestation_signature),
            "tbsFile": "release-attestation.tbs.json",
            "tbsSha256": sha256_bytes(release_attestation_tbs),
        },
        "releaseClass": (
            "production"
            if build_evidence.build_root_policy == BUILD_ROOT_POLICY_CLEAN
            else "preproduction"
        ),
        "releaseSpecSha256": spec_sha256,
        "schema": RELEASE_BUNDLE_SCHEMA,
        "targetPartition": {
            "address": spec.partition["address"],
            "name": spec.target_partition_name,
            "size": spec.partition["size"],
            "slot": spec.partition["slot"],
        },
        "trustedBuilderAttestation": {
            "authorityPublicKeySpkiSha256": (
                builder_attestation.authority_public_key_spki_sha256
            ),
            "file": TRUSTED_BUILDER_ATTESTATION_FILE,
            "sha256": builder_attestation.sha256,
            "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
            "signatureDomain": TRUSTED_BUILDER_ATTESTATION_DOMAIN.decode("ascii"),
        },
        "trustedBuilderAuthorityPolicy": {
            "file": TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
            "policyAuthorityPublicKeySpkiSha256": (
                builder_policy.policy_authority_public_key_spki_sha256
            ),
            "sha256": builder_policy.sha256,
            "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
            "signatureDomain": TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN.decode(
                "ascii"
            ),
        },
    }


def _spec_from_release_record(record: dict[str, object]) -> ReleaseSpec:
    contract = record.get("buildContract")
    target = record.get("targetPartition")
    policy = record.get("releasePolicy")
    factory_identity_authority_record = record.get("factoryIdentityAuthority")
    trust_record = record.get("productTrustAnchor")
    if (
        not isinstance(contract, dict)
        or not isinstance(target, dict)
        or not isinstance(policy, dict)
        or not isinstance(factory_identity_authority_record, dict)
        or not isinstance(trust_record, dict)
    ):
        fail("release.json build contract, release policy, or target partition is missing")
    if set(trust_record) != {
        "certificateDerHex",
        "certificateSha256",
        "descriptorSha256",
        "descriptorSize",
        "evidenceSha256",
        "spkiSha256",
        "trustedTimePolicy",
    }:
        fail("release.json product trust-anchor key allowlist mismatch")
    try:
        factory_identity_authority = factory_identity_authority_from_record(
            factory_identity_authority_record
        )
        product_trust_anchor = product_trust_anchor_from_record(
            {
                key: trust_record[key]
                for key in (
                    "certificateDerHex",
                    "certificateSha256",
                    "evidenceSha256",
                    "spkiSha256",
                    "trustedTimePolicy",
                )
            }
        )
    except ProductTrustAnchorError as error:
        fail(str(error))
    if factory_identity_authority.spki_sha256 == product_trust_anchor.spki_sha256:
        fail("release.json reuses the TLS product-CA key for factory identity")
    expected_trust_descriptor = product_trust_anchor.descriptor()
    if (
        not _is_plain_int(trust_record.get("descriptorSize"))
        or trust_record.get("descriptorSize") != len(expected_trust_descriptor)
        or _require_sha256_hex(
            trust_record.get("descriptorSha256"),
            "release.json product trust-anchor descriptor",
        )
        != sha256_bytes(expected_trust_descriptor)
    ):
        fail("release.json product trust-anchor descriptor binding is invalid")
    expected_contract_keys = {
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
    }
    if set(contract) != expected_contract_keys:
        fail("release.json buildContract key allowlist mismatch")
    target_name = target.get("name")
    if not isinstance(target_name, str) or target_name not in PARTITIONS:
        fail("release.json target partition is invalid")
    partition = PARTITIONS[target_name]
    expected_target = {
        "address": partition["address"],
        "name": target_name,
        "size": partition["size"],
        "slot": partition["slot"],
    }
    if not _strict_equal(target, expected_target):
        fail("release.json target partition contract is noncanonical")
    if set(policy) != {
        "efuseFloorMutationAuthorized",
        "runtimeConfirmationMayMutateEfuseFloor",
        "secureVersionRelation",
        "sourceSecureVersion",
    } or policy.get("efuseFloorMutationAuthorized") is not False or policy.get(
        "runtimeConfirmationMayMutateEfuseFloor"
    ) is not True or policy.get("secureVersionRelation") != "equal":
        fail("release.json secure-version policy is noncanonical")
    source_secure_version = _require_secure_version(
        policy.get("sourceSecureVersion"), "sourceSecureVersion"
    )
    temporary = {
        "schema": RELEASE_SPEC_SCHEMA,
        **contract,
        "sourceSecureVersion": source_secure_version,
        "targetPartition": target_name,
    }
    # Apply the same strict validation as a release spec without writing a file.
    if not isinstance(temporary["productIdHex"], str) or temporary[
        "productIdHex"
    ] != PRODUCT_ID.hex():
        fail("release.json product ID is invalid")
    image_role = _require_uint(temporary["imageRole"], 8, "imageRole", nonzero=True)
    role_contract = ROLE_CONTRACTS.get(image_role)
    if (
        role_contract is None
        or not isinstance(temporary["environment"], str)
        or temporary["environment"] not in role_contract["environments"]
    ):
        fail("release.json role/environment is not allowed")
    for name, expected in role_contract.items():
        if name != "environments" and temporary.get(name) != expected:
            fail(f"release.json {name} violates the role contract")
    secure_version = _require_secure_version(
        temporary["secureVersion"], "secureVersion"
    )
    if secure_version != source_secure_version:
        fail("release.json secure-version transition policy is invalid")
    return ReleaseSpec(
        environment=str(temporary["environment"]),
        product_id=PRODUCT_ID,
        image_role=image_role,
        reader_abi=_require_uint(temporary["readerAbi"], 16, "readerAbi", nonzero=True),
        writer_schema=_require_uint(
            temporary["writerSchema"], 16, "writerSchema", nonzero=True
        ),
        readable_schema_mask=_require_uint(
            temporary["readableSchemaMask"], 32, "readableSchemaMask"
        ),
        journal_abi=_require_uint(
            temporary["journalAbi"], 16, "journalAbi", nonzero=True
        ),
        authority_abi=_require_uint(
            temporary["authorityAbi"], 16, "authorityAbi", nonzero=True
        ),
        feature_mask=_require_uint(temporary["featureMask"], 32, "featureMask"),
        software_version=_require_uint(
            temporary["softwareVersion"], 64, "softwareVersion", nonzero=True
        ),
        source_secure_version=source_secure_version,
        secure_version=secure_version,
        target_partition_name=target_name,
        factory_identity_authority=factory_identity_authority,
        product_trust_anchor=product_trust_anchor,
    )


def validate_release_directory(
    directory: Path,
    secure_boot_public_path: Path,
    ota_public_path: Path,
    espsecure: Path,
    *,
    trusted_builder_authority_public_key_path: Path | None = None,
    allow_preproduction_evidence: bool = False,
) -> dict[str, object]:
    if allow_preproduction_evidence:
        fail("preproduction evidence can never form or validate a production-signable bundle")
    if directory.is_symlink():
        fail("release bundle directory must not be a symlink")
    root = directory.expanduser().resolve(strict=True)
    status = root.stat()
    if not root.is_dir() or status.st_uid != os.getuid() or stat.S_IMODE(status.st_mode) != 0o700:
        fail("release bundle directory must be current-user-owned with mode 700")
    names = {entry.name for entry in root.iterdir()}
    if names != BUNDLE_FILES:
        fail(f"release bundle file allowlist mismatch: {sorted(names)}")
    release_path = _safe_bundle_file(root, "release.json")
    _, release_bytes = _read_integrity_file(
        release_path, "release.json", maximum=128 * 1024
    )
    record = _decode_json_object(release_bytes, "release.json")
    if canonical_json(record) != release_bytes:
        fail("release.json must be canonical JSON")
    if set(record) != {
        "artifactScopeHex",
        "buildEvidence",
        "buildContract",
        "factoryIdentityAuthority",
        "factoryLifecycle",
        "format",
        "image",
        "manifest",
        "productTrustAnchor",
        "releaseClass",
        "releaseAttestation",
        "releasePolicy",
        "releaseSpecSha256",
        "schema",
        "targetPartition",
        "trustedBuilderAttestation",
        "trustedBuilderAuthorityPolicy",
    }:
        fail("release.json top-level key allowlist mismatch")
    if (
        not _is_plain_int(record.get("schema"))
        or record["schema"] != RELEASE_BUNDLE_SCHEMA
        or not _strict_equal(record.get("format"), RELEASE_FORMAT)
        or not _strict_equal(record.get("artifactScopeHex"), "00" * 16)
    ):
        fail("release.json schema, format, or artifact scope is invalid")
    if not _strict_equal(record.get("factoryLifecycle"), factory_policy_record()):
        fail("release.json factory lifecycle policy is invalid")
    spec_digest = _require_sha256_hex(
        record.get("releaseSpecSha256"), "release.json releaseSpecSha256"
    )
    spec = _spec_from_release_record(record)
    reconstructed_spec = spec.spec_json()
    if sha256_bytes(canonical_json(reconstructed_spec)) != spec_digest:
        fail("release.json release-spec digest does not match the bound contract")
    (
        _,
        secure_public,
        secure_fingerprint,
        _,
        ota_public,
        ota_fingerprint,
    ) = _load_public_keys(secure_boot_public_path, ota_public_path)
    builder_authority_public_key, builder_authority_fingerprint = (
        _load_trusted_builder_authority_public_key(
            trusted_builder_authority_public_key_path
        )
    )
    if builder_authority_fingerprint == ota_fingerprint:
        fail("trusted-builder and OTA release authorities must use distinct keys")
    build_evidence_path = _safe_bundle_file(root, BUILD_EVIDENCE_FILE)
    _, build_evidence_bytes = _read_integrity_file(
        build_evidence_path, BUILD_EVIDENCE_FILE, maximum=128 * 1024
    )
    builder_attestation_path = _safe_bundle_file(
        root, TRUSTED_BUILDER_ATTESTATION_FILE
    )
    _, builder_attestation_bytes = _read_integrity_file(
        builder_attestation_path,
        TRUSTED_BUILDER_ATTESTATION_FILE,
        maximum=16 * 1024,
    )
    builder_policy_path = _safe_bundle_file(
        root, TRUSTED_BUILDER_AUTHORITY_POLICY_FILE
    )
    _, builder_policy_bytes = _read_integrity_file(
        builder_policy_path,
        TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
        maximum=16 * 1024,
    )
    builder_policy = _parse_trusted_builder_authority_policy(
        builder_policy_bytes, ota_public
    )
    build_evidence = _parse_build_evidence_bytes(
        build_evidence_bytes,
        spec,
        spec_digest,
        allow_preproduction=False,
        trusted_builder_attestation_bytes=builder_attestation_bytes,
        trusted_builder_authority_public_key=builder_authority_public_key,
        trusted_builder_authority_policy=builder_policy,
    )
    builder_attestation = build_evidence.trusted_builder_attestation
    verified_builder_policy = build_evidence.trusted_builder_authority_policy
    if builder_attestation is None or verified_builder_policy is None:
        fail("release build evidence lacks trusted-builder authority")
    if not _strict_equal(
        record.get("factoryIdentityAuthority"),
        build_evidence.factory_identity_authority.record(),
    ):
        fail("release.json factory identity authority does not match build evidence")
    if not _strict_equal(
        record.get("productTrustAnchor"),
        {
            **build_evidence.product_trust_anchor.record(),
            "descriptorSha256": (
                build_evidence.product_trust_anchor_descriptor_sha256
            ),
            "descriptorSize": build_evidence.product_trust_anchor_descriptor_size,
        },
    ):
        fail("release.json product trust anchor does not match build evidence")
    if build_evidence.toolchain_execution_policy != TOOLCHAIN_POLICY_HERMETIC:
        fail("production bundle contains non-signable local toolchain evidence")
    expected_release_class = "production"
    if not _strict_equal(record.get("releaseClass"), expected_release_class):
        fail("release.json release class does not match build evidence")
    image_path = _safe_bundle_file(root, "image.sbv2.bin")
    image = inspect_signed_image(image_path, spec, secure_public, espsecure)
    _build_evidence_matches_image(
        build_evidence,
        unsigned_size=image.unsigned_logical_size,
        unsigned_sha256=image.unsigned_logical_sha256,
        app_secure_version=image.app_secure_version,
        descriptor=image.descriptor,
        descriptor_sha256=image.descriptor_sha256,
        product_trust_anchor=image.product_trust_anchor,
        product_trust_anchor_descriptor_sha256=(
            image.product_trust_anchor_descriptor_sha256
        ),
        product_trust_anchor_descriptor_size=(
            image.product_trust_anchor_descriptor_size
        ),
    )
    tbs_path = _safe_bundle_file(root, "manifest-v2.tbs.bin")
    manifest_path = _safe_bundle_file(root, "manifest-v2.bin")
    _, tbs = _read_integrity_file(
        tbs_path, "manifest-v2.tbs.bin", maximum=MANIFEST_TBS_BYTES
    )
    _, manifest = _read_integrity_file(
        manifest_path, "manifest-v2.bin", maximum=MANIFEST_BYTES
    )
    if len(tbs) != MANIFEST_TBS_BYTES or len(manifest) != MANIFEST_BYTES:
        fail("OTA manifest or TBS has an invalid exact length")
    if manifest[:MANIFEST_TBS_BYTES] != tbs:
        fail("manifest-v2.tbs.bin does not match manifest-v2.bin")
    decoded = decode_manifest_tbs(tbs)
    _manifest_matches_spec_and_image(decoded, spec, image)
    verify_manifest_signature(tbs, manifest[MANIFEST_TBS_BYTES:], ota_public)
    attestation_tbs_path = _safe_bundle_file(root, "release-attestation.tbs.json")
    attestation_signature_path = _safe_bundle_file(root, "release-attestation.sig")
    _, attestation_tbs = _read_integrity_file(
        attestation_tbs_path,
        "release-attestation.tbs.json",
        maximum=16 * 1024,
    )
    _, attestation_signature = _read_integrity_file(
        attestation_signature_path,
        "release-attestation.sig",
        maximum=64,
    )
    expected_attestation_tbs = _release_attestation_tbs(
        build_evidence_sha256=build_evidence.sha256,
        trusted_builder_attestation_sha256=builder_attestation.sha256,
        trusted_builder_authority_public_key_spki_sha256=(
            builder_authority_fingerprint
        ),
        trusted_builder_authority_policy_sha256=verified_builder_policy.sha256,
        image_sha256=image.sha256,
        manifest_tbs_sha256=sha256_bytes(tbs),
        release_spec_sha256=spec_digest,
    )
    if attestation_tbs != expected_attestation_tbs:
        fail("release attestation does not bind the exact image, manifest, spec, and evidence")
    verify_release_attestation(attestation_tbs, attestation_signature, ota_public)
    image_record = record.get("image")
    manifest_record = record.get("manifest")
    build_evidence_record = record.get("buildEvidence")
    builder_attestation_record = record.get("trustedBuilderAttestation")
    builder_policy_record = record.get("trustedBuilderAuthorityPolicy")
    attestation_record = record.get("releaseAttestation")
    expected_build_evidence_record = {
        "file": BUILD_EVIDENCE_FILE,
        "sha256": build_evidence.sha256,
    }
    if not isinstance(build_evidence_record, dict) or not _strict_equal(
        build_evidence_record, expected_build_evidence_record
    ):
        fail("release.json build-evidence record is invalid")
    expected_builder_attestation_record = {
        "authorityPublicKeySpkiSha256": builder_authority_fingerprint,
        "file": TRUSTED_BUILDER_ATTESTATION_FILE,
        "sha256": builder_attestation.sha256,
        "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
        "signatureDomain": TRUSTED_BUILDER_ATTESTATION_DOMAIN.decode("ascii"),
    }
    if not isinstance(builder_attestation_record, dict) or not _strict_equal(
        builder_attestation_record, expected_builder_attestation_record
    ):
        fail("release.json trusted-builder attestation record is invalid")
    expected_builder_policy_record = {
        "file": TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
        "policyAuthorityPublicKeySpkiSha256": ota_fingerprint,
        "sha256": verified_builder_policy.sha256,
        "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
        "signatureDomain": TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN.decode("ascii"),
    }
    if not isinstance(builder_policy_record, dict) or not _strict_equal(
        builder_policy_record, expected_builder_policy_record
    ):
        fail("release.json trusted-builder authority policy record is invalid")
    expected_attestation_record = {
        "authorityPublicKeySpkiSha256": ota_fingerprint,
        "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
        "signatureDomain": RELEASE_ATTESTATION_DOMAIN.decode("ascii"),
        "signatureFile": "release-attestation.sig",
        "signatureSha256": sha256_bytes(attestation_signature),
        "tbsFile": "release-attestation.tbs.json",
        "tbsSha256": sha256_bytes(attestation_tbs),
    }
    if not isinstance(attestation_record, dict) or not _strict_equal(
        attestation_record, expected_attestation_record
    ):
        fail("release.json release-attestation record is invalid")
    if not isinstance(image_record, dict) or set(image_record) != {
        "file",
        "secureBoot",
        "secureBootEfuseKeyDigestSha256",
        "secureBootPublicKeySpkiSha256",
        "sha256",
        "size",
        "unsignedLogicalSha256",
        "unsignedLogicalSize",
    }:
        fail("release.json image record key allowlist mismatch")
    if not isinstance(manifest_record, dict) or set(manifest_record) != {
        "file",
        "otaPublicKeySpkiSha256",
        "schema",
        "sha256",
        "signatureAlgorithm",
        "signatureDomain",
        "size",
        "tbsFile",
        "tbsSha256",
    }:
        fail("release.json manifest record key allowlist mismatch")
    expected_image_record = {
        "file": "image.sbv2.bin",
        "secureBoot": "RSA-3072 Secure Boot v2",
        "secureBootEfuseKeyDigestSha256": image.secure_boot_efuse_key_digest_sha256,
        "secureBootPublicKeySpkiSha256": secure_fingerprint,
        "sha256": image.sha256,
        "size": image.size,
        "unsignedLogicalSha256": image.unsigned_logical_sha256,
        "unsignedLogicalSize": image.unsigned_logical_size,
    }
    expected_manifest_record = {
        "file": "manifest-v2.bin",
        "otaPublicKeySpkiSha256": ota_fingerprint,
        "schema": MANIFEST_SCHEMA,
        "sha256": sha256_bytes(manifest),
        "signatureAlgorithm": "ECDSA P-256 SHA-256 raw low-S",
        "signatureDomain": MANIFEST_SIGNATURE_DOMAIN.decode("ascii"),
        "size": MANIFEST_BYTES,
        "tbsFile": "manifest-v2.tbs.bin",
        "tbsSha256": sha256_bytes(tbs),
    }
    if not _strict_equal(image_record, expected_image_record) or not _strict_equal(
        manifest_record, expected_manifest_record
    ):
        fail("release.json artifact hashes, lengths, algorithms, or key fingerprints mismatch")
    return record


def create_release_bundle(
    *,
    release_spec_path: Path,
    build_evidence_path: Path,
    output_path: Path,
    secure_boot_public_path: Path,
    ota_public_path: Path,
    espsecure: Path,
    unsigned_image_path: Path | None = None,
    signed_image_path: Path | None = None,
    secure_boot_private_path: Path | None = None,
    secure_boot_password_path: Path | None = None,
    ota_private_path: Path | None = None,
    ota_password_path: Path | None = None,
    manifest_signature_path: Path | None = None,
    release_attestation_signature_path: Path | None = None,
    trusted_builder_attestation_path: Path | None = None,
    trusted_builder_authority_public_key_path: Path | None = None,
    trusted_builder_authority_policy_path: Path | None = None,
    allow_preproduction_evidence: bool = False,
) -> Path:
    if allow_preproduction_evidence:
        fail("preproduction evidence cannot create a production signing request or bundle")
    if (
        unsigned_image_path is not None
        or
        secure_boot_private_path is not None or secure_boot_password_path is not None
        or ota_private_path is not None
        or ota_password_path is not None
    ):
        fail(
            "production bundle finalization never accepts local private keys or an "
            "unsigned image; use an authenticated external SBv2/HSM signing service"
        )
    if (
        signed_image_path is None
        or manifest_signature_path is None
        or release_attestation_signature_path is None
    ):
        fail(
            "production finalization requires an externally SBv2-signed image and "
            "paired manifest/release-attestation HSM signatures"
        )
    spec, spec_sha256 = parse_release_spec(release_spec_path)
    build_evidence = load_build_evidence(
        build_evidence_path,
        spec,
        spec_sha256,
        allow_preproduction=False,
        trusted_builder_attestation_path=trusted_builder_attestation_path,
        trusted_builder_authority_public_key_path=(
            trusted_builder_authority_public_key_path
        ),
        trusted_builder_authority_policy_path=(
            trusted_builder_authority_policy_path
        ),
        trusted_builder_policy_authority_public_key_path=(
            ota_public_path
        ),
    )
    if build_evidence.toolchain_execution_policy != TOOLCHAIN_POLICY_HERMETIC:
        fail(
            "production signing requires hermetic-readonly-attested toolchain evidence; "
            "local owner-cache audit evidence is non-signable"
        )
    (
        secure_public_path,
        secure_public,
        secure_fingerprint,
        _,
        ota_public,
        ota_fingerprint,
    ) = _load_public_keys(secure_boot_public_path, ota_public_path)
    builder_attestation = build_evidence.trusted_builder_attestation
    builder_policy = build_evidence.trusted_builder_authority_policy
    if builder_attestation is None or builder_policy is None:
        fail("production finalization requires trusted-builder authority")
    if builder_policy.policy_authority_public_key_spki_sha256 != ota_fingerprint:
        fail("trusted-builder policy authority differs from OTA release authority")
    if builder_attestation.authority_public_key_spki_sha256 == ota_fingerprint:
        fail("trusted-builder and OTA release authorities must use distinct keys")
    parent, name = _secure_output_parent(output_path)
    staging = Path(tempfile.mkdtemp(prefix=f".{name}.tmp-", dir=parent))
    os.chmod(staging, 0o700)
    signed_staged = staging / "image.sbv2.bin"
    try:
        _, signed_value = _read_integrity_file(
            signed_image_path, "externally signed application", maximum=MAX_IMAGE_BYTES
        )
        _write_exclusive(signed_staged, signed_value)
        image = inspect_signed_image(signed_staged, spec, secure_public, espsecure)
        _build_evidence_matches_image(
            build_evidence,
            unsigned_size=image.unsigned_logical_size,
            unsigned_sha256=image.unsigned_logical_sha256,
            app_secure_version=image.app_secure_version,
            descriptor=image.descriptor,
            descriptor_sha256=image.descriptor_sha256,
            product_trust_anchor=image.product_trust_anchor,
            product_trust_anchor_descriptor_sha256=(
                image.product_trust_anchor_descriptor_sha256
            ),
            product_trust_anchor_descriptor_size=(
                image.product_trust_anchor_descriptor_size
            ),
        )
        tbs = encode_manifest_tbs(spec, image)
        release_attestation_tbs = _release_attestation_tbs(
            build_evidence_sha256=build_evidence.sha256,
            trusted_builder_attestation_sha256=builder_attestation.sha256,
            trusted_builder_authority_public_key_spki_sha256=(
                builder_attestation.authority_public_key_spki_sha256
            ),
            trusted_builder_authority_policy_sha256=builder_policy.sha256,
            image_sha256=image.sha256,
            manifest_tbs_sha256=sha256_bytes(tbs),
            release_spec_sha256=spec_sha256,
        )
        _, signature = _read_integrity_file(
            manifest_signature_path, "external OTA manifest signature", maximum=64
        )
        verify_manifest_signature(tbs, signature, ota_public)
        _, release_attestation_signature = _read_integrity_file(
            release_attestation_signature_path,
            "external release-attestation signature",
            maximum=64,
        )
        verify_release_attestation(
            release_attestation_tbs,
            release_attestation_signature,
            ota_public,
        )
        manifest = tbs + signature
        record = _release_record(
            spec,
            spec_sha256,
            image,
            build_evidence,
            manifest,
            secure_fingerprint,
            ota_fingerprint,
            release_attestation_tbs,
            release_attestation_signature,
        )
        _write_exclusive(staging / "manifest-v2.tbs.bin", tbs)
        _write_exclusive(staging / "manifest-v2.bin", manifest)
        _write_exclusive(staging / BUILD_EVIDENCE_FILE, build_evidence.value)
        _write_exclusive(
            staging / TRUSTED_BUILDER_ATTESTATION_FILE,
            builder_attestation.value,
        )
        _write_exclusive(
            staging / TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
            builder_policy.value,
        )
        _write_exclusive(
            staging / "release-attestation.tbs.json", release_attestation_tbs
        )
        _write_exclusive(
            staging / "release-attestation.sig", release_attestation_signature
        )
        _write_exclusive(staging / "release.json", canonical_json(record))
        validate_release_directory(
            staging,
            secure_public_path,
            ota_public_path,
            espsecure,
            trusted_builder_authority_public_key_path=(
                trusted_builder_authority_public_key_path
            ),
        )
        _fsync_directory(staging)
        final = parent / name
        _rename_noreplace(staging, final)
        _fsync_directory(parent)
        return final
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def create_manifest_tbs_request(
    *,
    release_spec_path: Path,
    build_evidence_path: Path,
    signed_image_path: Path,
    secure_boot_public_path: Path,
    ota_public_path: Path,
    output_path: Path,
    espsecure: Path,
    trusted_builder_attestation_path: Path | None = None,
    trusted_builder_authority_public_key_path: Path | None = None,
    trusted_builder_authority_policy_path: Path | None = None,
    allow_preproduction_evidence: bool = False,
) -> Path:
    if allow_preproduction_evidence:
        fail("preproduction evidence cannot create a production signing request")
    spec, spec_sha256 = parse_release_spec(release_spec_path)
    build_evidence = load_build_evidence(
        build_evidence_path,
        spec,
        spec_sha256,
        allow_preproduction=False,
        trusted_builder_attestation_path=trusted_builder_attestation_path,
        trusted_builder_authority_public_key_path=(
            trusted_builder_authority_public_key_path
        ),
        trusted_builder_authority_policy_path=(
            trusted_builder_authority_policy_path
        ),
        trusted_builder_policy_authority_public_key_path=(
            ota_public_path
        ),
    )
    if build_evidence.toolchain_execution_policy != TOOLCHAIN_POLICY_HERMETIC:
        fail(
            "production signing requires hermetic-readonly-attested toolchain evidence; "
            "local owner-cache audit evidence is non-signable"
        )
    _, secure_public, _, _, _, ota_fingerprint = _load_public_keys(
        secure_boot_public_path, ota_public_path
    )
    builder_attestation = build_evidence.trusted_builder_attestation
    builder_policy = build_evidence.trusted_builder_authority_policy
    if builder_attestation is None or builder_policy is None:
        fail("production signing request requires trusted-builder authority")
    if builder_policy.policy_authority_public_key_spki_sha256 != ota_fingerprint:
        fail("trusted-builder policy authority differs from OTA release authority")
    if builder_attestation.authority_public_key_spki_sha256 == ota_fingerprint:
        fail("trusted-builder and OTA release authorities must use distinct keys")
    image = inspect_signed_image(
        signed_image_path, spec, secure_public, espsecure
    )
    _build_evidence_matches_image(
        build_evidence,
        unsigned_size=image.unsigned_logical_size,
        unsigned_sha256=image.unsigned_logical_sha256,
        app_secure_version=image.app_secure_version,
        descriptor=image.descriptor,
        descriptor_sha256=image.descriptor_sha256,
        product_trust_anchor=image.product_trust_anchor,
        product_trust_anchor_descriptor_sha256=(
            image.product_trust_anchor_descriptor_sha256
        ),
        product_trust_anchor_descriptor_size=(
            image.product_trust_anchor_descriptor_size
        ),
    )
    manifest_tbs = encode_manifest_tbs(spec, image)
    attestation_tbs = _release_attestation_tbs(
        build_evidence_sha256=build_evidence.sha256,
        trusted_builder_attestation_sha256=builder_attestation.sha256,
        trusted_builder_authority_public_key_spki_sha256=(
            builder_attestation.authority_public_key_spki_sha256
        ),
        trusted_builder_authority_policy_sha256=builder_policy.sha256,
        image_sha256=image.sha256,
        manifest_tbs_sha256=sha256_bytes(manifest_tbs),
        release_spec_sha256=spec_sha256,
    )
    parent, name = _secure_output_parent(output_path)
    staging = Path(tempfile.mkdtemp(prefix=f".{name}.tmp-", dir=parent))
    os.chmod(staging, 0o700)
    try:
        _write_exclusive(staging / "manifest-v2.tbs.bin", manifest_tbs)
        _write_exclusive(staging / "release-attestation.tbs.json", attestation_tbs)
        _write_exclusive(staging / BUILD_EVIDENCE_FILE, build_evidence.value)
        _write_exclusive(
            staging / TRUSTED_BUILDER_ATTESTATION_FILE,
            builder_attestation.value,
        )
        _write_exclusive(
            staging / TRUSTED_BUILDER_AUTHORITY_POLICY_FILE,
            builder_policy.value,
        )
        _fsync_directory(staging)
        final = parent / name
        _rename_noreplace(staging, final)
        _fsync_directory(parent)
        return final
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise


__all__ = [
    "FactoryDryRunError",
    "MANIFEST_SIGNATURE_DOMAIN",
    "OtaReleaseError",
    "TRUSTED_BUILDER_ATTESTATION_DOMAIN",
    "TRUSTED_BUILDER_ATTESTATION_FILE",
    "TRUSTED_BUILDER_AUTHORITY_POLICY_DOMAIN",
    "TRUSTED_BUILDER_AUTHORITY_POLICY_FILE",
    "atomic_write_output",
    "create_manifest_tbs_request",
    "create_release_bundle",
    "decode_manifest_tbs",
    "encode_manifest_tbs",
    "inspect_signed_image",
    "locate_tool",
    "parse_release_spec",
    "sign_manifest_tbs",
    "sign_release_attestation",
    "sign_trusted_builder_attestation",
    "sign_trusted_builder_authority_policy",
    "trusted_builder_attestation_tbs",
    "validate_release_directory",
    "verify_manifest_signature",
    "verify_release_attestation",
]
