#!/usr/bin/env python3
"""Source contracts for Role-3 INTERNAL memory and terminal-receipt lifetime."""

from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
OWNER_SOURCE = (
    ROOT / "lib/rangelink_production/src/platform_v5_operational_owner.cpp"
)
BOOT_SOURCE = (
    ROOT / "lib/rangelink_production/src/platform_v5_operational_boot.cpp"
)
OTA_SOURCE = ROOT / "lib/rangelink_production/src/platform_ota.cpp"
MIGRATION_SOURCE = ROOT / "lib/rangelink_production/src/platform_migration.cpp"


def function_body(source: str, signature: str) -> str:
    start = source.find(signature)
    if start < 0:
        raise AssertionError(f"missing function signature: {signature}")
    opening = source.find("{", start)
    if opening < 0:
        raise AssertionError(f"missing function body: {signature}")
    depth = 0
    for index in range(opening, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"unterminated function body: {signature}")


def position(body: str, token: str) -> int:
    result = body.find(token)
    if result < 0:
        raise AssertionError(f"missing token {token!r}")
    return result


class V5OperationalOwnerMemoryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.owner = OWNER_SOURCE.read_text(encoding="utf-8")
        cls.boot = BOOT_SOURCE.read_text(encoding="utf-8")
        cls.ota = OTA_SOURCE.read_text(encoding="utf-8")
        cls.migration = MIGRATION_SOURCE.read_text(encoding="utf-8")

    def test_target_owner_allocation_is_exact_aligned_and_internal(self) -> None:
        allocator = function_body(
            self.owner, "void *allocateV5OperationalOwnerStorage("
        )
        self.assertIn("heap_caps_aligned_alloc(", allocator)
        self.assertIn(
            "alignment, size, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT",
            allocator,
        )
        self.assertNotIn("heap_caps_malloc(", allocator)
        self.assertNotIn("MALLOC_CAP_SPIRAM", allocator)
        self.assertIn("static_assert(sizeof(Impl) == 75160U", self.owner)
        self.assertIn("static_assert(alignof(Impl) == 8U", self.owner)

    def test_adjacent_typed_allocators_request_their_exact_alignment(self) -> None:
        ota_allocator = function_body(
            self.ota, "void *allocateOtaBootGuardStorage("
        )
        self.assertIn("heap_caps_aligned_alloc(", ota_allocator)
        self.assertIn(
            "alignment, bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT",
            ota_allocator,
        )
        self.assertNotIn("heap_caps_malloc(", ota_allocator)

        migration_allocator = function_body(
            self.migration, "void *allocateMigrationBootGuardStorage("
        )
        self.assertIn("heap_caps_aligned_alloc(", migration_allocator)
        self.assertIn(
            "alignment, bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT",
            migration_allocator,
        )
        self.assertNotIn("heap_caps_malloc(", migration_allocator)

    def test_all_target_heap_allocations_are_explicitly_classified(self) -> None:
        source_root = ROOT / "lib/rangelink_production/src"
        ordinary: dict[str, int] = {}
        aligned: dict[str, int] = {}
        for path in sorted(source_root.glob("*.cpp")):
            source = path.read_text(encoding="utf-8")
            ordinary_count = source.count("heap_caps_malloc(")
            aligned_count = source.count("heap_caps_aligned_alloc(")
            if ordinary_count:
                ordinary[path.name] = ordinary_count
            if aligned_count:
                aligned[path.name] = aligned_count

        # Ordinary allocations are raw images/LAN arena, plus the bounded
        # renewal worker's INTERNAL data and task stack. These two owners have
        # explicit lifetime, admission and zeroization checks below.
        self.assertEqual(
            ordinary,
            {"persistent_state.cpp": 1, "platform_ota.cpp": 1,
             "platform_lan.cpp": 1, "ble_channel_renewal.cpp": 2},
        )
        self.assertEqual(
            aligned,
            {
                "migration_authority.cpp": 1,
                "platform_ble.cpp": 1,
                "platform_lan.cpp": 2,
                "platform_migration.cpp": 1,
                "platform_ota.cpp": 1,
                "platform_rescue_ota.cpp": 1,
                "platform_rescue_service.cpp": 1,
                "platform_rescue_transport.cpp": 1,
                "platform_role1_cutover_parking_adapter.cpp": 2,
                "platform_role1_migration_subsystem.cpp": 2,
                "platform_role1_rescue_installer.cpp": 1,
                "platform_uwb.cpp": 1,
                "platform_v5_operational_owner.cpp": 1,
                "platform_wifi_setup_service.cpp": 1,
            },
        )

        persistent = (source_root / "persistent_state.cpp").read_text(
            encoding="utf-8"
        )
        ota = (source_root / "platform_ota.cpp").read_text(encoding="utf-8")
        self.assertIn(
            "scratch_ = static_cast<uint8_t *>(heap_caps_malloc(", persistent
        )
        self.assertIn(
            "buffer = static_cast<uint8_t *>(heap_caps_malloc(", ota
        )
        renewal = (source_root / "ble_channel_renewal.cpp").read_text(encoding="utf-8")
        self.assertIn("heap_caps_malloc(sizeof(WorkerData), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)", renewal)
        self.assertIn("heap_caps_malloc(sizeof(WorkerTask), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT)", renewal)
        self.assertIn("sizeof(WorkerData) + sizeof(WorkerTask) + 4096U", renewal)
        self.assertIn("StackType_t stack[4096 / sizeof(StackType_t)]", renewal)
        self.assertNotIn("MALLOC_CAP_SPIRAM", renewal)
        self.assertIn("eTaskGetState(static_cast<TaskHandle_t>(task_)) != eSuspended", renewal)
        for owner, kind in (("data_", "WorkerData"), ("task_memory_", "WorkerTask")):
            self.assertLess(renewal.index(f"CryptoProvider::secureZero({owner}, sizeof({kind}))"),
                            renewal.index(f"heap_caps_free({owner})"))
        self.assertIn("if (worker_stack_reserved.load(std::memory_order_acquire)) return false;", renewal)

        # Offline probing and on-demand task startup now share one retained
        # owner. Classify its memory rather than requiring duplicate allocators.
        uwb = (source_root / "platform_uwb.cpp").read_text(encoding="utf-8")
        reserve = function_body(uwb, "bool ProductionUwbRadio::reserveRuntimeStorage()")
        self.assertIn("alignof(Impl), sizeof(Impl)", reserve)
        self.assertIn("MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT", reserve)
        self.assertNotIn("MALLOC_CAP_SPIRAM", reserve)
        for signature in ("bool ProductionUwbRadio::probeOffline()",
                          "bool ProductionUwbRadio::begin()"):
            entry = function_body(uwb, signature)
            self.assertIn("reserveRuntimeStorage()", entry)
            self.assertNotIn("heap_caps_aligned_alloc(", entry)

        lan = (source_root / "platform_lan.cpp").read_text(encoding="utf-8")
        tls_rotation_owner = function_body(
            lan, "bool attachTlsIdentityRotationOwner("
        )
        self.assertIn(
            "8U, kTlsRotationOperationWorkspaceBytes,\n"
            "            MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT",
            tls_rotation_owner,
        )
        self.assertIn(
            "CryptoProvider::secureZero(\n"
            "                tls_identity_operation_workspace,\n"
            "                tls_identity_operation_workspace_capacity);\n"
            "            heap_caps_free(tls_identity_operation_workspace);",
            lan,
        )

        rescue_transport = (
            source_root / "platform_rescue_transport.cpp"
        ).read_text(encoding="utf-8")
        allocator = function_body(
            rescue_transport, "void *allocateRole2RescueTransportIo("
        )
        self.assertIn(
            "kRole2RescueTransportObjectAlignment, bytes", allocator
        )
        self.assertIn(
            "alignof(Impl) <= kRole2RescueTransportObjectAlignment",
            rescue_transport,
        )

    def test_promotion_predecessor_reuses_decoded_state(self) -> None:
        self.assertNotIn("PersistentState predecessor_decoded", self.owner)
        self.assertNotIn("predecessor_decoded", self.owner)
        self.assertIn("PersistentState decoded;", self.owner)
        self.assertIn("uint8_t workspace[kV5CapsuleMaximumBytes];", self.owner)
        self.assertIn(
            "uint8_t frozen_legacy[kPersistentImageMaximumBytes];", self.owner
        )

        load = function_body(self.owner, "bool loadAuthorityPredecessor(")
        self.assertIn("clearPersistentState(decoded)", load)
        self.assertIn("workspace, length, decoded, metadata", load)

        preflight = function_body(self.owner, "bool preflightPromotionRecovery(")
        self.assertIn("platformProbeOfflineSecurity(hardware, decoded)", preflight)
        self.assertIn("journal_quality, decoded", preflight)
        self.assertIn("root.capsule.slot,\n                decoded", preflight)
        self.assertIn("clearPersistentState(decoded)", preflight)
        self.assertIn("impl_->publisher.recover(\n            impl_->decoded", self.owner)

    def test_pending_receipt_uses_owner_slot_and_validity_is_last(self) -> None:
        commit = function_body(
            self.boot,
            "AtomicV5OperationalBootRootOps::commitOrVerifyActive(",
        )
        self.assertNotIn("OtaTerminalReceipt receipt", commit)
        guard = position(commit, "struct PendingReceiptClearGuard final")
        make = position(commit, "pending_receipt_))")
        acceptance = position(
            commit, "authority_.issueOtaDurableAuthorityAcceptance("
        )
        metadata = position(commit, "authority_metadata_ = next_metadata;")
        checkpoint = position(
            commit,
            "checkpoint_ =\n        V5OperationalBootCheckpoint::"
            "ActiveConfirmedPendingConsume;",
        )
        valid = position(commit, "pending_receipt_valid_ = true;")
        release = position(commit, "pending_receipt_clear.release();")
        self.assertLess(guard, make)
        self.assertLess(make, acceptance)
        self.assertLess(acceptance, metadata)
        self.assertLess(metadata, checkpoint)
        self.assertLess(checkpoint, valid)
        self.assertLess(valid, release)
        self.assertIn("valid = false;", commit)
        self.assertIn(
            "CryptoProvider::secureZero(&receipt, sizeof(receipt))", commit
        )


if __name__ == "__main__":
    unittest.main()
