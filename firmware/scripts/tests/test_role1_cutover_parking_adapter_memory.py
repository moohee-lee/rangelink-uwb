#!/usr/bin/env python3
"""Executable source contract for Role-1 cutover memory phase separation."""

from __future__ import annotations

import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[3]
SOURCE = (
    ROOT
    / "firmware/lib/rangelink_production/src/"
    / "platform_role1_cutover_parking_adapter.cpp"
).read_text(encoding="utf-8")
HEADER = (
    ROOT
    / "firmware/lib/rangelink_production/src/rangelink_production/"
    / "platform_role1_cutover_parking_adapter.h"
).read_text(encoding="utf-8")


def between(text: str, start: str, end: str) -> str:
    start_index = text.index(start)
    end_index = text.index(end, start_index + len(start))
    return text[start_index:end_index]


class CutoverAdapterMemoryContract(unittest.TestCase):
    def test_empty_boot_retains_only_legacy_availability_reservation(self) -> None:
        begin = between(
            SOURCE,
            "bool ProductionRole1CutoverParkingAdapter::begin(",
            "bool ProductionRole1CutoverParkingAdapter::ready() const",
        )
        self.assertLess(
            begin.index("reserveLegacyMemory()"), begin.index("beginBase(")
        )
        self.assertNotIn("reserveHeavyMemory()", begin)
        base = between(SOURCE, "bool beginBase(", "};\n\nProductionRole1")
        empty = base.index("Role1CutoverParkingRequestStatus::Empty")
        pending = base.index("pending = true", empty)
        working = base.index("reserveHeavyMemory()", pending)
        roots = base.index("bindRequestToFreshPhysicalRoots(", working)
        self.assertLess(empty, pending)
        self.assertLess(pending, working)
        self.assertLess(working, roots)

    def test_recovered_allocation_failure_is_restart_only(self) -> None:
        base = between(SOURCE, "bool beginBase(", "};\n\nProductionRole1")
        reserve_failure = between(
            base, "if (!reserveHeavyMemory()", "Role1CutoverParkingAdapterWorkingSet"
        )
        self.assertIn("uncertain_restart = true", reserve_failure)
        self.assertIn("releaseHeavyMemory()", reserve_failure)
        recovery_latch = between(
            SOURCE,
            "Role1CutoverParkingRecoveryPermit permit;",
            "impl_->advance_required = true",
        )
        self.assertIn("releaseHeavyMemory()", recovery_latch)

    def test_live_working_allocation_precedes_roots_and_boundary(self) -> None:
        accept = between(
            SOURCE,
            "ProductionRole1CutoverParkingAdapter::acceptAuthenticatedCutover(",
            "authenticatedCutoverResultWritten(",
        )
        reserve = accept.index("reserveHeavyMemory()")
        parse = accept.index("parseLanEnvelope(")
        protected_read = accept.index("acquireScratchLease()")
        boundary = accept.index("enterCutoverParkingBoundary(")
        stage = accept.index("request_store.stageExact(")
        self.assertLess(reserve, parse)
        self.assertLess(reserve, protected_read)
        self.assertLess(protected_read, boundary)
        self.assertLess(boundary, stage)
        self.assertLess(
            accept.index("markBoundaryCrossed()", boundary), stage
        )
        self.assertNotIn("reserveLegacyMemory()", accept)
        self.assertNotIn("heap_caps_malloc", accept)

    def test_preboundary_rejection_keeps_legacy_but_terminal_releases_all(self) -> None:
        guard = between(
            SOURCE, "struct HeavyRetentionGuard final", "PersistentState *state"
        )
        self.assertIn("releaseWorkingMemory()", guard)
        self.assertIn("releaseHeavyMemory()", guard)
        self.assertIn("boundary_crossed", guard)
        uncertain = between(
            SOURCE,
            "authenticatedCutoverResultUncertain(",
            "ProductionRole1CutoverParkingAdapter::advanceOne(",
        )
        self.assertIn("releaseHeavyMemory()", uncertain)

    def test_advance_has_no_allocation_and_retains_only_intermediate_success(self) -> None:
        advance = between(
            SOURCE,
            "ProductionRole1CutoverParkingAdapter::advanceOne(",
            "} // namespace production",
        )
        self.assertNotIn("reserveHeavyMemory", advance)
        self.assertNotIn("reserveLegacyMemory", advance)
        self.assertNotIn("heap_caps_malloc", advance)
        self.assertIn("HeavyRetentionGuard heavy_retention(*impl_, true)", advance)
        self.assertIn("heavy_memory.legacyData()", advance)
        self.assertIn("scratch.data()", advance)
        self.assertIn("BootSelectionJournalCommitted", advance)
        self.assertIn("heavy_retention.retain()", advance)
        self.assertIn("restart_requested = true", advance)

    def test_host_testable_owner_exposes_two_exact_phases(self) -> None:
        arena = between(
            HEADER,
            "class Role1CutoverParkingAdapterMemoryArena final",
            "} // namespace production",
        )
        self.assertIn("bool reserveLegacy(", arena)
        self.assertIn("bool reserveWorking(", arena)
        self.assertIn("void clearWorking()", arena)
        self.assertIn("void clear()", arena)
        self.assertIn("size_t largestBlockBytes() const", arena)
        self.assertIn("working_owner_.overlaps(", arena)

    def test_xtensa_memory_contract_is_compile_time_bounded(self) -> None:
        self.assertIn(
            "sizeof(Role1CutoverParkingAdapterWorkingSet) == 23928U", SOURCE
        )
        self.assertIn(
            "sizeof(Impl) == 3856U", SOURCE
        )
        self.assertIn("kLegacyPersistentV4EncodedBytes", SOURCE)

    def test_boot_selection_records_are_not_stack_allocated(self) -> None:
        selector = between(
            SOURCE,
            "Role1RescueMaintenanceBootSelectionStatus applySelection(",
            "private:\n    AtomicMigrationAuthorityStore &authority_store_",
        )
        self.assertIn("working_.clear()", selector)
        self.assertIn("working_.authority", selector)
        self.assertIn("working_.metadata", selector)
        self.assertIn("working_.journal", selector)
        self.assertNotIn("MigrationAuthorityRecord fresh_authority =", selector)
        self.assertIn("boot_selection_working", SOURCE)


if __name__ == "__main__":
    unittest.main()
