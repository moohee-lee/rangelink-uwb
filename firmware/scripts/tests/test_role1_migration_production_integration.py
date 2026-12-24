#!/usr/bin/env python3
"""Source-order contracts for the production Role-1 migration composition.

These checks intentionally cover invariants that a successful C++ compile
cannot prove: early journal recovery ordering, permanent writer gating and the
absence of a Role-1 fallback in the Role-3 branch.
"""

from pathlib import Path
import unittest


REPOSITORY = Path(__file__).resolve().parents[3]
MAIN = REPOSITORY / "firmware/src/production_main.cpp"
SUBSYSTEM = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src/platform_role1_migration_subsystem.cpp"
)
SUBSYSTEM_HEADER = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src/rangelink_production"
    / "platform_role1_migration_subsystem.h"
)
CUTOVER_ADAPTER = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src"
    / "platform_role1_cutover_parking_adapter.cpp"
)
TRANSPORT_JOURNAL = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src"
    / "role1_migration_transport_journal.cpp"
)
TRANSPORT_JOURNAL_HEADER = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src/rangelink_production"
    / "role1_migration_transport_journal.h"
)
TRANSPORT_SERVICE = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src"
    / "role1_migration_transport_service.cpp"
)
TRANSPORT_PLATFORM = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src"
    / "platform_role1_migration_transport.cpp"
)
PERSISTENT_STATE = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src/persistent_state.cpp"
)
PLATFORM_LAN = (
    REPOSITORY
    / "firmware/lib/rangelink_production/src/platform_lan.cpp"
)


def between(value: str, begin: str, end: str) -> str:
    start = value.index(begin)
    finish = value.index(end, start + len(begin))
    return value[start:finish]


class Role1MigrationProductionIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.main = MAIN.read_text(encoding="utf-8")
        cls.subsystem = SUBSYSTEM.read_text(encoding="utf-8")
        cls.header = SUBSYSTEM_HEADER.read_text(encoding="utf-8")
        cls.cutover_adapter = CUTOVER_ADAPTER.read_text(encoding="utf-8")
        cls.transport_journal = TRANSPORT_JOURNAL.read_text(encoding="utf-8")
        cls.transport_journal_header = TRANSPORT_JOURNAL_HEADER.read_text(
            encoding="utf-8"
        )
        cls.transport_service = TRANSPORT_SERVICE.read_text(encoding="utf-8")
        cls.transport_platform = TRANSPORT_PLATFORM.read_text(encoding="utf-8")
        cls.persistent_state = PERSISTENT_STATE.read_text(encoding="utf-8")
        cls.platform_lan = PLATFORM_LAN.read_text(encoding="utf-8")

    def test_identity_lifecycle_boot_owners_share_one_internal_arena(self) -> None:
        self.assertIn("kIdentityLifecycleWorkspaceBytes", self.main)
        self.assertIn("kTlsIdentityRuntimeWorkspaceBytes", self.main)
        self.assertIn(
            "controller_rotation_workspace[kIdentityLifecycleWorkspaceBytes]",
            self.main,
        )
        self.assertNotIn("tls_identity_rotation_workspace", self.main)

    def test_boot_journal_recovery_precedes_every_normal_owner(self) -> None:
        setup = self.main[self.main.index("void setup()") :]
        early = setup.index("role1_migration.beginEarly(")
        preflight = setup.index(
            "role1_migration.preflightCutoverRecovery(", early
        )
        receipt = setup.index(
            "role1_migration.preflightMaintenanceReceiptRecovery()",
            preflight,
        )
        phase12 = setup.index(
            "role1_migration.preflightRescueValidationWriteRecovery(",
            receipt,
        )
        offline = setup.index("probeOfflineLocalHealth();", phase12)
        reconciled = setup.index("role1_migration.reconcileBoot(", offline)
        legacy_guard = setup.index("migration_boot_guard.begin(", reconciled)
        wifi = setup.index("wifi.begin(", legacy_guard)
        self.assertLess(early, preflight)
        self.assertLess(preflight, receipt)
        self.assertLess(receipt, phase12)
        self.assertLess(phase12, offline)
        self.assertLess(offline, reconciled)
        self.assertLess(reconciled, legacy_guard)
        self.assertLess(legacy_guard, wifi)

    def test_phase12_boot_uses_typed_ota_terminal_before_any_normal_probe(
        self,
    ) -> None:
        setup = self.main[self.main.index("void setup()") :]
        cutover = setup.index(
            "role1_migration.preflightCutoverRecovery("
        )
        phase12 = setup.index(
            "role1_migration.preflightRescueValidationWriteRecovery(",
            cutover,
        )
        candidate = setup.index(
            "role1_migration.rescueValidationWritePreflightRequired()",
            phase12,
        )
        source_security = setup.index(
            "platformProbeOfflineSecurity(", candidate
        )
        source_security_passed = setup.index(
            "phase12_source_security.passed()", source_security
        )
        guard_begin = setup.index("ota_boot_guard.begin(", source_security_passed)
        passed_health = setup.index("OtaLocalHealth::Passed", guard_begin)
        typed_terminal = setup.index(
            "ota_boot_guard.rescueValidationWriteReady()", candidate
        )
        authorize = setup.index(
            "role1_migration.authorizeRescueValidationWriteRetry(",
            typed_terminal,
        )
        stored_sta = setup.index("wifi.beginStoredStaOnly(", authorize)
        offline = setup.index("probeOfflineLocalHealth();", candidate)
        old_reconcile = setup.index("role1_migration.reconcileBoot(", offline)
        legacy_guard = setup.index("migration_boot_guard.begin(", old_reconcile)
        self.assertLess(cutover, phase12)
        self.assertLess(phase12, candidate)
        self.assertLess(candidate, source_security)
        self.assertLess(source_security, source_security_passed)
        self.assertLess(source_security_passed, guard_begin)
        self.assertLess(guard_begin, passed_health)
        self.assertLess(passed_health, typed_terminal)
        self.assertLess(typed_terminal, authorize)
        self.assertLess(authorize, stored_sta)
        self.assertLess(stored_sta, offline)
        self.assertLess(offline, old_reconcile)
        self.assertLess(old_reconcile, legacy_guard)

        candidate_branch = between(
            setup,
            "if (role1_migration.rescueValidationWritePreflightRequired())",
            "const OfflineLocalHealthEvidence offline_health",
        )
        self.assertIn("ota_boot_guard.begin(", candidate_branch)
        self.assertIn("platformProbeOfflineSecurity(", candidate_branch)
        self.assertIn("phase12_source_security.passed()", candidate_branch)
        self.assertIn("false,\n            OtaLocalHealth::Passed", candidate_branch)
        self.assertIn("ota_boot_guard.rescueValidationWriteReady()", candidate_branch)
        self.assertIn("authorizeRescueValidationWriteRetry(", candidate_branch)
        self.assertIn("RescueValidationWriteRetry", candidate_branch)
        self.assertIn("scratch.release()", candidate_branch)
        self.assertIn("wifi.beginStoredStaOnly(", candidate_branch)
        self.assertIn("migration_sticky_runtime = true", candidate_branch)
        self.assertNotIn("probeOfflineLocalHealth", candidate_branch)
        self.assertNotIn("OtaLocalHealth::Pending", candidate_branch)
        self.assertNotIn("platformProbeWifiDriverOffline", candidate_branch)
        self.assertNotIn("migration_boot_guard.begin(", candidate_branch)
        self.assertNotIn("wifi.begin(\n", candidate_branch)
        self.assertNotIn("ble_gatt.begin(", candidate_branch)
        self.assertNotIn("uwb_radio.begin(", candidate_branch)
        self.assertNotIn("lan_bridge.begin(", candidate_branch)

        self.assertEqual(
            setup.count(
                "role1_migration.preflightRescueValidationWriteRecovery("
            ),
            1,
        )
        self.assertEqual(
            setup.count("role1_migration.authorizeRescueValidationWriteRetry("),
            1,
        )

    def test_sticky_boot_is_stored_sta_and_migration_only(self) -> None:
        setup = self.main[self.main.index("void setup()") :]
        sticky = between(
            setup,
            "if (role1_migration.stickyResumeRequired())",
            "if (!role1_migration.normalRuntimeEligible())",
        )
        self.assertIn("wifi.beginStoredStaOnly(", sticky)
        self.assertIn("migration_sticky_runtime = true", sticky)
        self.assertNotIn("ble_gatt.begin(", sticky)
        self.assertNotIn("uwb_radio.begin(", sticky)
        self.assertNotIn("lan_bridge.begin(", sticky)

        loop = self.main[self.main.index("void loop()") :]
        sticky_loop = between(
            loop,
            "if (migration_sticky_runtime)",
            "if (!runtime_ready) return;",
        )
        self.assertIn("role1_migration.beginStickyLan()", sticky_loop)
        self.assertNotIn("handlePhysicalButton", sticky_loop)
        self.assertNotIn("ble_gatt.begin", sticky_loop)
        self.assertNotIn("uwb_radio.begin", sticky_loop)
        self.assertNotIn("lan_bridge.begin(", sticky_loop)

    def test_writer_latch_is_checked_before_normal_runtime_actions(self) -> None:
        loop = self.main[self.main.index("void loop()") :]
        latch = loop.index("role1_migration.normalWritersPermanentlyLatched()")
        button = loop.index("handlePhysicalButton(now_ms)", latch)
        ble = loop.index("ble_gatt.begin(", button)
        uwb = loop.index("reconcileUwbRuntimeDemand(now_ms, epoch_ms)", button)
        self.assertLess(latch, button)
        self.assertLess(button, ble)
        self.assertLess(button, uwb)
        demand = between(
            self.main,
            "bool reconcileUwbRuntimeDemand(",
            "#endif",
        )
        self.assertIn("uwb_radio.begin()", demand)

    def test_prefreeze_recovery_evidence_is_fresh_exact_and_one_shot(self) -> None:
        seam = between(
            self.subsystem,
            "bool stickyPreFreezeRecoveryBoundaryLive(",
            "bool freezeAllNormalWriters(",
        )
        self.assertIn("early_recovery_window", seam)
        self.assertIn("early_recovery_boundary_consumed", seam)
        self.assertIn("lan.running()", seam)
        self.assertIn("ble.running()", seam)
        self.assertIn("uwb.running()", seam)
        self.assertIn("wifi.connected()", seam)
        self.assertIn("self->early_recovery_boundary_consumed = true", seam)
        self.assertIn("verifier->load(", seam)
        self.assertIn("Role1MigrationTransportStage::PreFreezeIntent", seam)
        self.assertIn(
            "preFreezeIntentEqual(intent, working.pre_freeze_intent)",
            seam,
        )

    def test_role3_has_no_role1_fallback_or_v4_load(self) -> None:
        includes = self.main[: self.main.index("namespace {")]
        role3 = between(
            includes,
            "#elif RANGELINK_OTA_IMAGE_ROLE == 3",
            "#else\n#error \"unsupported RANGELINK_OTA_IMAGE_ROLE\"",
        )
        self.assertNotIn("platform_role1", role3)
        self.assertNotIn("platform_migration", role3)
        self.assertIn("platform_v5_operational_owner.h", role3)

        setup = self.main[self.main.index("void setup()") : self.main.index("void loop()")]
        fail_closed = between(
            setup,
            "#if RANGELINK_OTA_IMAGE_ROLE == 3",
            "#else",
        )
        self.assertIn("OperationalRuntimeUnavailable", fail_closed)
        self.assertIn("v5_operational_owner.begin()", fail_closed)
        self.assertIn(
            "ProductionV5OperationalOwnerStatus::ActiveRuntimeReady",
            fail_closed,
        )
        self.assertIn("v5_boot.active_runtime_allowed", fail_closed)
        self.assertIn("v5_operational_owner.activeRuntimeReady()", fail_closed)
        self.assertNotIn("runtimeStore().load", fail_closed)
        self.assertNotIn("protected_store.begin", fail_closed)

        globals_before_setup = self.main[: self.main.index("void setup()")]
        self.assertEqual(
            globals_before_setup.count(
                "ProductionV5OperationalOwner v5_operational_owner"
            ),
            1,
        )

    def test_composition_root_is_pointer_sized_and_uses_borrowed_scratch(self) -> None:
        private = self.header[self.header.index("private:") :]
        self.assertIn("Impl *impl_;", private)
        self.assertNotIn("ScratchLease", private)
        self.assertNotIn("uint8_t scratch", self.header)
        self.assertIn("scratch.data(), scratch.capacity()", self.subsystem)

    def test_terminal_evidence_uses_preallocated_scrubbed_boot_working_set(
        self,
    ) -> None:
        working = between(
            self.subsystem,
            "struct Role1BootReconcileWorkingSet final",
            "class Role1BootReconcileAttempt final",
        )
        self.assertIn(
            "InPlace<EspOtaCoordinatorPlatform> terminal_observer", working
        )
        self.assertIn(
            "InPlace<OtaBootCoordinator> terminal_boot_coordinator", working
        )
        self.assertIn("OtaBootObservation terminal_observation", working)
        self.assertIn("V5CapsuleMetadata capsule_metadata", working)
        self.assertIn("~Role1BootReconcileWorkingSet() { finish(); }", working)
        self.assertIn("return !active && core.idle()", working)
        self.assertIn("if (!idle()) return false", working)
        self.assertIn("terminal_observer.get() == nullptr", working)
        self.assertIn("terminal_boot_coordinator.get() == nullptr", working)
        self.assertIn("finish();\n            return false;", working)
        self.assertIn("clearTerminalObservation();", working)
        self.assertLess(
            working.index("observer->endScratchSession()"),
            working.index("terminal_observer.reset()"),
        )
        self.assertIn(
            "CryptoProvider::secureZero(&terminal_observation", working
        )
        self.assertIn("CryptoProvider::secureZero(&capsule_metadata", working)

        evidence = between(
            self.subsystem,
            "bool freshTerminalEvidence(",
            "bool preflightCutoverRecovery(",
        )
        self.assertIn("working.terminal_observer.emplace()", evidence)
        self.assertIn(
            "working.terminal_boot_coordinator.emplace()", evidence
        )
        self.assertIn(
            "OtaBootObservation &observation = "
            "working.terminal_observation",
            evidence,
        )
        self.assertIn("working.clearTerminalObservation()", evidence)
        self.assertIn(
            "MigrationAuthorityRecord &current_authority", evidence
        )
        self.assertIn(
            "MigrationAuthorityMetadata &authority_metadata", evidence
        )
        self.assertIn("working.capsule_metadata", evidence)
        self.assertNotIn("EspOtaCoordinatorPlatform observer;", evidence)
        self.assertNotIn("OtaBootCoordinator boot_coordinator;", evidence)
        self.assertNotIn("OtaBootObservation observation =", evidence)
        self.assertNotIn("MigrationAuthorityRecord current_authority =", evidence)
        self.assertNotIn("MigrationAuthorityMetadata authority_metadata =", evidence)
        self.assertNotIn("V5CapsuleMetadata capsule_metadata =", evidence)

        attempt = between(
            self.subsystem,
            "class Role1BootReconcileAttempt final",
            "bool bytesEqual(",
        )
        self.assertIn("~Role1BootReconcileAttempt() { working_.finish(); }", attempt)
        reconcile = between(
            self.subsystem,
            "ProductionRole1MigrationSubsystemBootResult reconcile(",
            "bool quiesceAllNormalWriters()",
        )
        self.assertLess(
            reconcile.index("if (!working.begin())"),
            reconcile.index(
                "Role1BootReconcileAttempt working_attempt(working)"
            ),
        )

    def test_restart_requires_writer_and_transport_scrub_acknowledgements(self) -> None:
        restart = between(
            self.subsystem,
            "bool safeRestart()",
            "\n};\n\nbool ProductionRole1MigrationSubsystem::"
            "releaseRescueValidationBootGuard(",
        )
        self.assertIn("const bool writers_quiesced = quiesceAllNormalWriters()", restart)
        self.assertIn("confirmFrozenTransportShutdownAndPiiScrub()", restart)
        self.assertIn("restart_authorized && writers_quiesced", restart)
        self.assertIn("!lan.running()", restart)
        self.assertIn("!ble.running()", restart)
        self.assertIn("!uwb.running()", restart)
        self.assertIn("!wifi.connected()", restart)
        self.assertIn("!wifi.provisioningActive()", restart)

        handler = between(
            self.main,
            "bool handleRole1MigrationRestart()",
            "#endif\n\n} // namespace",
        )
        self.assertLess(
            handler.index("role1_migration.prepareSafeRestart()"),
            handler.index("scrubDecodedRuntimeState()"),
        )
        self.assertLess(
            handler.index("scrubDecodedRuntimeState()"),
            handler.index("esp_restart()"),
        )

    def test_sticky_phase12_failure_restarts_before_same_boot_retry(self) -> None:
        loop = self.main[self.main.index("void loop()") :]
        sticky = between(
            loop,
            "if (migration_sticky_runtime)",
            "if (!runtime_ready) return;",
        )
        first_restart = sticky.index("handleRole1MigrationRestart()")
        self.assertLess(first_restart, sticky.index("wifi.loop(now_ms)"))
        begin = sticky.index("role1_migration.beginStickyLan()")
        begin_failure = sticky.index("handleRole1MigrationRestart()", begin)
        begin_report = sticky.index("reportGate(", begin_failure)
        self.assertLess(begin, begin_failure)
        self.assertLess(begin_failure, begin_report)
        pump = sticky.index("lan_bridge.loop(now_ms, sticky_epoch_ms, &epoch_clock)")
        post_pump_restart = sticky.index(
            "handleRole1MigrationRestart()", pump
        )
        final_report = sticky.index("reportGate(", post_pump_restart)
        self.assertLess(pump, post_pump_restart)
        self.assertLess(post_pump_restart, final_report)
        self.assertNotIn("authorizeRescueValidationWriteRetry", sticky)
        self.assertNotIn("preflightRescueValidationWriteRecovery", sticky)
        self.assertNotIn("probeOfflineLocalHealth", sticky)
        self.assertNotIn("ble_gatt.begin", sticky)
        self.assertNotIn("uwb_radio.begin", sticky)

    def test_phase12_capability_consume_reloads_both_canonical_roots(self) -> None:
        consume = between(
            self.subsystem,
            "bool consumePhase12BootAuthorization(",
            "bool startStickyLan()",
        )
        ota_load = consume.index("ota_journal_store.load(")
        transport_load = consume.index("transport_observer.observe(", ota_load)
        ota_exact = consume.index(
            "role1OtaJournalSnapshotsExact(\n"
            "                    phase12_consume_working.ota_record",
            transport_load,
        )
        transport_exact = consume.index(
            "role1MigrationTransportSnapshotsExact(\n"
            "                    phase12_consume_working.transport_record",
            ota_exact,
        )
        burn = consume.index(
            "phase12_authorization_outstanding = false", transport_exact
        )
        scrub = consume.index("phase12_consume_working.finish()", burn)
        release = consume.index("releasePhase12Guard()", scrub)
        restart = consume.index("early_restart_required = true", release)
        result = consume.index("return exact && guard_released", restart)
        self.assertLess(ota_load, transport_load)
        self.assertLess(transport_load, ota_exact)
        self.assertLess(ota_exact, transport_exact)
        self.assertLess(transport_exact, burn)
        self.assertLess(burn, scrub)
        self.assertLess(scrub, release)
        self.assertLess(release, restart)
        self.assertLess(restart, result)
        self.assertIn("phase12_ota_compare_workspace", consume)
        self.assertIn("phase12_transport_compare_workspace", consume)
        self.assertNotIn("transport_journal.load(", consume)

        reject = between(
            self.subsystem,
            "bool rejectStickyAuthenticatedTransportAttempt()",
            "bool stickyPreFreezeRecoveryBoundaryLive(",
        )
        self.assertIn("phase12_boot_authorization.clear()", reject)
        self.assertNotIn("releasePhase12Guard", reject)

        release_helper = between(
            self.subsystem,
            "bool releasePhase12Guard()",
            "~Impl() override",
        )
        self.assertLess(
            release_helper.index("phase12_guard = nullptr"),
            release_helper.index("releaseRescueValidationBootGuard"),
        )
        self.assertLess(
            release_helper.index("phase12_guard_observation_serial = 0"),
            release_helper.index("releaseRescueValidationBootGuard"),
        )
        self.assertLess(
            release_helper.index("phase12_guard_boot_nonce = 0"),
            release_helper.index("releaseRescueValidationBootGuard"),
        )

    def test_boot_working_set_is_internal_dynamic_and_released_before_network(
        self,
    ) -> None:
        begin = between(
            self.subsystem,
            "bool ProductionRole1MigrationSubsystem::beginEarly(",
            "bool ProductionRole1MigrationSubsystem::preflightCutoverRecovery(",
        )
        boot_allocate = begin.index(
            "sizeof(Role1BootReconcileWorkingSet)"
        )
        impl_allocate = begin.index("sizeof(Impl)", boot_allocate)
        self.assertLess(boot_allocate, impl_allocate)
        self.assertIn("MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT", begin)
        self.assertIn("boot_working->~Role1BootReconcileWorkingSet()", begin)
        self.assertIn("CryptoProvider::secureZero(boot_working", begin)
        self.assertIn("heap_caps_free(boot_working)", begin)

        impl_members = between(
            self.subsystem,
            "struct ProductionRole1MigrationSubsystem::Impl final",
            "Impl(\n",
        )
        self.assertIn("Role1BootReconcileWorkingSet *boot_working", impl_members)
        self.assertNotIn("Role1BootReconcileWorkingSet boot_working;", impl_members)
        self.assertIn("Role1Phase12ConsumeWorkingSet phase12_consume_working", impl_members)

        release = between(
            self.subsystem,
            "bool releaseBootWorkingSetBeforeNetwork() {",
            "bool releasePhase12Guard()",
        )
        self.assertIn(
            "Role1MigrationBootWorkingSetReleaseFacts facts", release
        )
        self.assertIn(
            "role1MigrationBootWorkingSetReleaseDecision(facts)", release
        )
        self.assertIn(
            "Role1MigrationBootWorkingSetReleaseDecision::Release", release
        )
        self.assertIn("boot_working->idle()", release)
        self.assertIn("phase12_consume_working.active", release)
        self.assertIn("lan.running()", release)
        self.assertIn("ble.running()", release)
        self.assertIn("uwb.running()", release)
        self.assertIn("wifi.connected()", release)
        self.assertIn("destroyBootWorkingSet()", release)

        setup = self.main[self.main.index("void setup()") :]
        cutover = between(
            setup,
            "if (role1_migration.cutoverParkingMaintenanceRequired())",
            "// Classify a retained phase-12 rescue-validation write",
        )
        self.assertLess(
            cutover.index("releaseBootWorkingSetBeforeNetwork()"),
            cutover.index("scratch.release()"),
        )
        phase12 = between(
            setup,
            "if (role1_migration.rescueValidationWritePreflightRequired())",
            "const OfflineLocalHealthEvidence offline_health",
        )
        self.assertLess(
            phase12.index("releaseBootWorkingSetBeforeNetwork()"),
            phase12.index("scratch.release()"),
        )
        reconcile = setup.index("role1_migration.reconcileBoot(")
        release_after_reconcile = setup.index(
            "role1_migration.releaseBootWorkingSetBeforeNetwork()", reconcile
        )
        normal_wifi = setup.index("wifi.begin(\n", release_after_reconcile)
        self.assertLess(reconcile, release_after_reconcile)
        self.assertLess(release_after_reconcile, normal_wifi)

    def test_normal_guard_owners_are_sequential_and_never_read_after_release(
        self,
    ) -> None:
        setup = self.main[self.main.index("void setup()") : self.main.index("void loop()")]
        role1_ota = between(
            setup,
            "#elif RANGELINK_OTA_IMAGE_ROLE == 1\n    bool ota_boot_ready",
            "#endif\n    if (!ota_boot_ready)",
        )
        ordinary = between(
            role1_ota,
            "if (migration_preflight_ready)",
            "} else {",
        )
        receipt = ordinary.index(
            "ProductionMigrationLegacyBootHandoffReceipt legacy_handoff"
        )
        early_release = ordinary.index(
            "migration_boot_guard.releaseLegacyBootDecisionBeforeOta()",
            receipt,
        )
        first_receipt_gate = ordinary.index(
            "if (!legacy_handoff.released())", early_release
        )
        ota_begin = ordinary.index("ota_boot_guard.begin(", first_receipt_gate)
        retained_receipt_gate = ordinary.index(
            "!legacy_handoff.released()", ota_begin
        )
        migration_latch = ordinary.index(
            "migration_boot_guard_normal_handoff_complete = true",
            retained_receipt_gate,
        )
        self.assertLess(receipt, early_release)
        self.assertLess(early_release, first_receipt_gate)
        self.assertLess(first_receipt_gate, ota_begin)
        self.assertLess(ota_begin, retained_receipt_gate)
        self.assertLess(retained_receipt_gate, migration_latch)
        # Once the move-only receipt has consumed and scrubbed the migration
        # graph, that branch may retain only the receipt and append-only latch.
        self.assertNotIn(
            "migration_boot_guard.",
            ordinary[
                early_release
                + len("migration_boot_guard.releaseLegacyBootDecisionBeforeOta()") :
            ],
        )

        bootstrap = role1_ota[role1_ota.index("} else {") :]
        self.assertIn("ota_boot_guard.begin(", bootstrap)
        self.assertIn("scratch, security, true,", bootstrap)
        self.assertNotIn("releaseLegacyBootDecisionBeforeOta", bootstrap)

        bootstrap_retry = setup.index("if (pristine_bootstrap_only) {")
        retry_begin = setup.index("migration_boot_guard.begin(", bootstrap_retry)
        final_role1 = setup.index(
            "#elif RANGELINK_OTA_IMAGE_ROLE == 1\n    if (pristine_bootstrap_only)",
            retry_begin,
        )
        bootstrap_healthy = setup.index(
            "!migration_boot_guard.healthy() || !ota_boot_guard.healthy()",
            final_role1,
        )
        late_migration_release = setup.index(
            "migration_boot_guard.releaseAfterNormalRuntimeHandoff()",
            bootstrap_healthy,
        )
        nonbootstrap_latch_gate = setup.index(
            "!migration_boot_guard_normal_handoff_complete",
            late_migration_release,
        )
        ota_release = setup.index(
            "ota_boot_guard.releaseAfterNormalRuntimeHandoff()",
            nonbootstrap_latch_gate,
        )
        ota_latch = setup.index(
            "ota_boot_guard_normal_handoff_complete = true", ota_release
        )
        wifi = setup.index("wifi.begin(\n", ota_latch)
        self.assertLess(bootstrap_retry, retry_begin)
        self.assertLess(retry_begin, bootstrap_healthy)
        self.assertLess(bootstrap_healthy, late_migration_release)
        self.assertLess(late_migration_release, nonbootstrap_latch_gate)
        self.assertLess(nonbootstrap_latch_gate, ota_release)
        self.assertLess(ota_release, ota_latch)
        self.assertLess(ota_latch, wifi)

        loop = self.main[self.main.index("void loop()") :]
        self.assertIn("!migration_boot_guard_normal_handoff_complete", loop)
        self.assertIn("!ota_boot_guard_normal_handoff_complete", loop)
        self.assertNotIn("migration_boot_guard.healthy()", loop)
        self.assertNotIn("migration_boot_guard.status()", loop)
        self.assertNotIn("migration_boot_guard.protectedRoot()", loop)
        self.assertNotIn("ota_boot_guard.healthy()", loop)
        self.assertNotIn("ota_boot_guard.journal()", loop)
        self.assertNotIn("ota_boot_guard.terminalObservation", loop)

    def test_ordinary_offline_probe_has_real_scratch_backing_gap(self) -> None:
        setup = self.main[
            self.main.index("void setup()") : self.main.index("void loop()")
        ]
        phase12 = setup.index(
            "role1_migration.rescueValidationWritePreflightRequired()"
        )
        gap = setup.index(
            "const bool ordinary_offline_probe_scratch_gap", phase12
        )
        campaign = setup.index("!role1_migration.campaignPresent()", gap)
        lease_release = setup.index("scratch.release()", campaign)
        backing_release = setup.index(
            "releaseIdleScratchBackingForOfflineProbe()", lease_release
        )
        exact_release = setup.index(
            "PersistentScratchBackingReleaseStatus::Released",
            backing_release,
        )
        probe = setup.index("probeOfflineLocalHealth()", exact_release)
        reacquire = setup.index(
            "scratch = runtimeStore().acquireScratchLease()", probe
        )
        reacquire_gate = setup.index("if (!scratch.valid())", reacquire)
        reconcile = setup.index("role1_migration.reconcileBoot(", reacquire_gate)
        migration_journal = setup.index(
            "OtaJournalRecord migration_preflight_journal", reconcile
        )
        migration_guard = setup.index(
            "migration_boot_guard.begin(", migration_journal
        )
        bootstrap_classification = setup.index(
            "const bool pristine_bootstrap_only", migration_guard
        )
        self.assertLess(phase12, gap)
        self.assertLess(gap, campaign)
        self.assertLess(campaign, lease_release)
        self.assertLess(lease_release, backing_release)
        self.assertLess(backing_release, exact_release)
        self.assertLess(exact_release, probe)
        self.assertLess(probe, reacquire)
        self.assertLess(reacquire, reacquire_gate)
        self.assertLess(reacquire_gate, reconcile)
        self.assertLess(reconcile, migration_journal)
        self.assertLess(migration_journal, migration_guard)
        self.assertLess(migration_guard, bootstrap_classification)
        self.assertIn(
            "not-yet-classified\n    // pristine authority/lifecycle bootstrap",
            setup[phase12:probe],
        )
        self.assertEqual(
            self.main.count("releaseIdleScratchBackingForOfflineProbe()"), 1
        )

        release = between(
            self.persistent_state,
            "AtomicPersistentStore::releaseIdleScratchBackingForOfflineProbe()",
            "bool AtomicPersistentStore::ownsScratchLease(",
        )
        claim = release.index("ScratchState::BackingReleaseOperation")
        root = release.index("!loaded_ || quarantined_", claim)
        wipe_free = release.index("destroyScratch()", root)
        idle = release.index("ScratchState::Idle", wipe_free)
        self.assertLess(claim, root)
        self.assertLess(root, wipe_free)
        self.assertLess(wipe_free, idle)
        self.assertIn("PersistentScratchBackingReleaseStatus::Busy", release)
        self.assertIn("PersistentScratchBackingReleaseStatus::InvalidState", release)

    def test_phase12_authenticated_attempt_is_bound_before_runtime_open(
        self,
    ) -> None:
        sticky = between(
            self.transport_service,
            "ProductionRole1MigrationTransportService::acceptAuthenticatedStickyResume(",
            "ProductionRole1MigrationTransportService::mapRuntimeOpenResult(",
        )
        durable_attempt = sticky.index("journal_.beginFreshAttempt(")
        bind_attempt = sticky.index(
            "platform_.bindFreshAuthenticatedAttempt(", durable_attempt
        )
        runtime_open = sticky.index("runtime_.openAuthenticated(", bind_attempt)
        self.assertLess(durable_attempt, bind_attempt)
        self.assertLess(bind_attempt, runtime_open)

        journal_failure = sticky[
            sticky.index("if (last_journal_status_", durable_attempt) : bind_attempt
        ]
        self.assertIn("platform_.rejectFreshAuthenticatedAttempt()", journal_failure)
        self.assertIn("recovery_restart_required_ = true", journal_failure)
        self.assertIn(
            "state_ = Role1MigrationTransportServiceState::Faulted",
            journal_failure,
        )
        self.assertNotIn("runtime_.openAuthenticated(", journal_failure)

        bind_failure = sticky[
            sticky.index("if (!platform_.bindFreshAuthenticatedAttempt(", durable_attempt) :
            sticky.index("binding_ = observation.binding", bind_attempt)
        ]
        self.assertIn("platform_.rejectFreshAuthenticatedAttempt()", bind_failure)
        self.assertIn("recovery_restart_required_ = true", bind_failure)
        self.assertIn("return abandonActiveAttempt(", bind_failure)
        self.assertNotIn("runtime_.openAuthenticated(", bind_failure)

        delegate = between(
            self.transport_platform,
            "bool ProductionRole1MigrationLanPlatformOps::bindFreshAuthenticatedAttempt(",
            "bool ProductionRole1MigrationLanPlatformOps::stateMatchesFrozenRoot()",
        )
        self.assertIn(
            "writer_barrier_->bindStickyAuthenticatedTransportAttempt(",
            delegate,
        )
        self.assertIn(
            "writer_barrier_->rejectStickyAuthenticatedTransportAttempt()",
            delegate,
        )

        barrier = between(
            self.subsystem,
            "bool bindStickyAuthenticatedTransportAttempt(",
            "bool stickyPreFreezeRecoveryBoundaryLive(",
        )
        transition = barrier.index("role1MigrationFreshAttemptTransitionExact(")
        snapshot = barrier.index("phase12_transport_attempt_snapshot", transition)
        latch = barrier.index("phase12_transport_attempt_bound = true", snapshot)
        reject = barrier.index("phase12_boot_authorization.clear()", latch)
        self.assertLess(transition, snapshot)
        self.assertLess(snapshot, latch)
        self.assertLess(latch, reject)
        self.assertIn("phase12_authorization_outstanding = false", barrier)
        self.assertIn("phase12_authorized = false", barrier)

        consume = between(
            self.subsystem,
            "bool consumePhase12BootAuthorization(",
            "bool startStickyLan()",
        )
        bound = consume.index("phase12_transport_attempt_bound")
        fresh_load = consume.index("transport_observer.observe(", bound)
        exact_attempt = consume.index(
            "phase12_transport_attempt_snapshot", fresh_load
        )
        burn = consume.index("phase12_transport_attempt_bound = false", exact_attempt)
        self.assertLess(bound, fresh_load)
        self.assertLess(fresh_load, exact_attempt)
        self.assertLess(exact_attempt, burn)

    def test_cutover_recovery_skips_normal_guards_and_reuses_sole_scratch(self) -> None:
        preflight = between(
            self.subsystem,
            "bool preflightCutoverRecovery(",
            "ProductionRole1MigrationSubsystemBootResult reconcile(",
        )
        reconcile = between(
            self.subsystem,
            "ProductionRole1MigrationSubsystemBootResult reconcile(",
            "bool quiesceAllNormalWriters()",
        )
        self.assertIn("cutover.begin(", preflight)
        self.assertNotIn(
            "ProductionRole1MigrationConsumedLiveRootVerifier", preflight
        )
        self.assertNotIn("constructAndAttachFinalTransport", preflight)
        self.assertNotIn("attachRole1CutoverParkingIngress", preflight)
        old_live_roots = reconcile.index(
            "ProductionRole1MigrationConsumedLiveRootVerifier"
        )
        self.assertGreater(old_live_roots, 0)
        self.assertNotIn("cutover.begin(", reconcile)
        self.assertEqual(self.subsystem.count("cutover.begin("), 1)

        pending = preflight[
            preflight.index("if (!cutover.durableRequestPending())") :
        ]
        self.assertIn("CutoverParking", pending)
        self.assertIn("cutoverParkingRuntimeTornDown()", pending)
        self.assertIn("cutover.cutoverAdvanceRequired()", pending)
        self.assertIn("return recovered", pending)
        self.assertNotIn(
            "ProductionRole1MigrationConsumedLiveRootVerifier", pending
        )

        setup = self.main[self.main.index("void setup()") :]
        routed = setup.index(
            "role1_migration.preflightCutoverRecovery("
        )
        recovered = setup.index(
            "role1_migration.cutoverParkingMaintenanceRequired()"
        )
        offline = setup.index("probeOfflineLocalHealth();", recovered)
        old_reconcile = setup.index("role1_migration.reconcileBoot(", offline)
        legacy_guard = setup.index("migration_boot_guard.begin(", recovered)
        self.assertLess(routed, recovered)
        self.assertLess(recovered, offline)
        self.assertLess(offline, old_reconcile)
        self.assertLess(recovered, legacy_guard)
        branch = between(
            setup,
            "if (role1_migration.cutoverParkingMaintenanceRequired())",
            "if (!role1_migration.preflightRescueValidationWriteRecovery(",
        )
        self.assertIn("scratch.release()", branch)
        self.assertIn("migration_cutover_runtime = true", branch)
        self.assertNotIn("wifi.begin", branch)
        self.assertNotIn("lan_bridge.begin", branch)
        self.assertNotIn("probeOfflineLocalHealth", branch)

        loop = self.main[self.main.index("void loop()") :]
        cutover = between(
            loop,
            "if (migration_cutover_runtime)",
            "if (migration_sticky_runtime)",
        )
        self.assertIn("runtimeStore().acquireScratchLease()", cutover)
        self.assertIn("advanceCutoverParking(", cutover)
        self.assertIn("scrubDecodedRuntimeState()", cutover)
        self.assertNotIn("wifi.loop", cutover)
        self.assertNotIn("lan_bridge.loop", cutover)

    def test_cutover_preflight_is_one_shot_and_required_by_old_reconcile(self) -> None:
        preflight = between(
            self.subsystem,
            "bool preflightCutoverRecovery(",
            "ProductionRole1MigrationSubsystemBootResult reconcile(",
        )
        reconcile = between(
            self.subsystem,
            "ProductionRole1MigrationSubsystemBootResult reconcile(",
            "bool quiesceAllNormalWriters()",
        )
        self.assertIn("cutover_preflight_attempted", preflight)
        self.assertIn("cutover_preflight_attempted = true", preflight)
        self.assertIn("cutover_preflight_complete = true", preflight)
        self.assertIn("early_cutover_recovery_window = true", preflight)
        self.assertIn("early_cutover_recovery_window = false", preflight)
        self.assertIn("!cutover_preflight_attempted", reconcile)
        self.assertIn("!cutover_preflight_complete", reconcile)
        self.assertIn("!cutover.ready()", reconcile)

        setup = self.main[self.main.index("void setup()") :]
        self.assertEqual(
            setup.count("role1_migration.preflightCutoverRecovery("), 1
        )
        preflight_call = setup.index(
            "role1_migration.preflightCutoverRecovery("
        )
        offline_probe = setup.index("probeOfflineLocalHealth();")
        old_reconcile = setup.index("role1_migration.reconcileBoot(")
        self.assertLess(preflight_call, offline_probe)
        self.assertLess(offline_probe, old_reconcile)

    def test_receipt_admission_recovery_is_an_early_hard_gate(self) -> None:
        setup = self.main[self.main.index("void setup()") :]
        cutover = setup.index(
            "role1_migration.preflightCutoverRecovery("
        )
        receipt = setup.index(
            "role1_migration.preflightMaintenanceReceiptRecovery()",
            cutover,
        )
        scratch_release = setup.index("scratch.release()", cutover)
        scratch_reacquire = setup.index(
            "scratch = runtimeStore().acquireScratchLease()", receipt
        )
        phase12 = setup.index(
            "role1_migration.preflightRescueValidationWriteRecovery(",
            receipt,
        )
        offline = setup.index("probeOfflineLocalHealth();", phase12)
        wifi = setup.index("wifi.begin", receipt)
        self.assertLess(cutover, receipt)
        self.assertLess(cutover, scratch_release)
        self.assertLess(scratch_release, receipt)
        self.assertLess(receipt, scratch_reacquire)
        self.assertLess(receipt, phase12)
        self.assertLess(receipt, offline)
        self.assertLess(receipt, wifi)
        self.assertEqual(
            setup.count(
                "role1_migration.preflightMaintenanceReceiptRecovery()"
            ),
            1,
        )

        preflight = between(
            self.subsystem,
            "bool preflightMaintenanceReceiptRecovery()",
            "void destroyFinalTransport()",
        )
        self.assertIn("receipt_preflight_attempted", preflight)
        self.assertIn("lan.preflightMaintenanceReceiptRecovery(", preflight)
        self.assertIn("RecoveryRequired", preflight)
        self.assertIn("crossImageMaintenancePresent()", self.subsystem)
        self.assertIn(
            "receipt_journal.hasRetainedEntries()", self.platform_lan
        )
        reconcile = between(
            self.subsystem,
            "ProductionRole1MigrationSubsystemBootResult reconcile(",
            "bool quiesceAllNormalWriters()",
        )
        self.assertIn("!receipt_preflight_complete", reconcile)

    def test_cutover_teardown_is_gated_by_fresh_full_ack_state(self) -> None:
        loop = self.main[self.main.index("void loop()") :]
        offline = between(
            loop,
            "if (migration_cutover_runtime)",
            "if (migration_sticky_runtime)",
        )
        self.assertLess(
            offline.index("cutoverParkingAdvanceRequired()"),
            offline.index("prepareCutoverParkingAdvance()"),
        )

        latched = between(
            loop,
            "if (role1_migration.normalWritersPermanentlyLatched())",
            "handlePhysicalButton(now_ms)",
        )
        self.assertIn(
            "lan_bridge.loop(now_ms, migration_epoch_ms, &epoch_clock)", latched
        )
        self.assertGreaterEqual(latched.count("cutoverParkingAdvanceRequired()"), 2)
        self.assertGreaterEqual(latched.count("prepareCutoverParkingAdvance()"), 2)

        normal_start = loop.index("handlePhysicalButton(now_ms)")
        normal_lan = loop.index(
            "lan_bridge.loop(now_ms, epoch_ms, &epoch_clock)", normal_start
        )
        acknowledged = loop.index(
            "role1_migration.cutoverParkingAdvanceRequired()", normal_lan
        )
        teardown = loop.index(
            "role1_migration.prepareCutoverParkingAdvance()", acknowledged
        )
        self.assertLess(normal_lan, acknowledged)
        self.assertLess(acknowledged, teardown)

    def test_cutover_barriers_live_and_recovered_authority_families(self) -> None:
        self.assertIn("public Role1CutoverParkingWriterBarrier", self.subsystem)
        live = between(
            self.subsystem,
            "bool enterCutoverParkingBoundary(",
            "bool recoverCutoverParkingBoundary(",
        )
        recovered = between(
            self.subsystem,
            "bool recoverCutoverParkingBoundary(",
            "bool cutoverParkingBoundaryLatched()",
        )
        self.assertIn(
            "lan.role1CutoverParkingAuthenticatedBindingLive(binding)", live
        )
        self.assertIn("normal_plane_locked = true", live)
        self.assertIn("lan.enterRole1CutoverParkingBoundary(", live)
        self.assertIn("permit.valid()", recovered)
        self.assertIn("permit.campaignOperationId()", recovered)
        self.assertIn("early_cutover_recovery_window", recovered)
        self.assertIn("Uninitialized", recovered)
        self.assertIn("normal_plane_locked", recovered)
        self.assertIn("transport_namespace_ready", recovered)
        self.assertIn("Role1MigrationTransportStage::Consumed", recovered)
        self.assertIn("final_transport_attached", recovered)
        self.assertIn("lan.running()", recovered)
        self.assertIn("ble.running()", recovered)
        self.assertIn("uwb.running()", recovered)
        self.assertIn("wifi.connected()", recovered)
        self.assertNotIn(
            "role1CutoverParkingAuthenticatedBindingLive", recovered
        )

    def test_cutover_advance_handles_every_final_boot_selection_status(self) -> None:
        advance = between(
            self.subsystem,
            "bool advanceCutoverParking(",
            "bool normalAuthenticatedBindingLive(",
        )
        self.assertIn(
            "Role1CutoverParkingStatus::BootSelectionJournalCommitted",
            advance,
        )
        self.assertIn(
            "Role1CutoverParkingStatus::BootSelectionApplied", advance
        )
        self.assertIn(
            "Role1CutoverParkingStatus::BootSelectionAlreadyApplied",
            advance,
        )
        self.assertNotIn(
            "Role1CutoverParkingStatus::AlreadyComplete", advance
        )

    def test_cutover_reserves_legacy_at_boot_and_working_before_boundary(self) -> None:
        begin = between(
            self.cutover_adapter,
            "bool ProductionRole1CutoverParkingAdapter::begin(",
            "bool ProductionRole1CutoverParkingAdapter::ready() const",
        )
        reserve = begin.index("reserveLegacyMemory()")
        base = begin.index("beginBase(", reserve)
        self.assertLess(reserve, base)
        self.assertNotIn("reserveHeavyMemory()", begin[:base])

        begin_base = between(
            self.cutover_adapter,
            "bool beginBase(",
            "\n};\n\nProductionRole1CutoverParkingAdapter::",
        )
        empty = begin_base.index(
            "loaded == Role1CutoverParkingRequestStatus::Empty"
        )
        pending = begin_base.index("pending = true", empty)
        heavy = begin_base.index("reserveHeavyMemory()", pending)
        bind = begin_base.index("bindRequestToFreshPhysicalRoots(", heavy)
        self.assertLess(empty, pending)
        self.assertLess(pending, heavy)
        self.assertLess(heavy, bind)

        ready = between(
            self.cutover_adapter,
            "bool ProductionRole1CutoverParkingAdapter::ready() const",
            "bool ProductionRole1CutoverParkingAdapter::durableRequestPending() const",
        )
        self.assertIn(
            "heavy_memory.legacyReady(kLegacyPersistentV4EncodedBytes)", ready
        )
        self.assertIn("!impl_->pending || impl_->heavyMemoryReady()", ready)

        accept = between(
            self.cutover_adapter,
            "ProductionRole1CutoverParkingAdapter::acceptAuthenticatedCutover(",
            "authenticatedCutoverResultWritten(",
        )
        self.assertIn("readyForAuthenticatedCutover()", accept)
        reserve_heavy = accept.index("reserveHeavyMemory()")
        parse = accept.index("parseLanEnvelope(", reserve_heavy)
        preflight = accept.index("preflightAuthenticatedRequest(", parse)
        boundary = accept.index("enterCutoverParkingBoundary(", preflight)
        stage = accept.index("request_store.stageExact(", boundary)
        self.assertLess(reserve_heavy, parse)
        self.assertLess(
            preflight,
            boundary,
        )
        self.assertLess(
            boundary,
            stage,
        )
        self.assertIn("impl_->advance_required = false", accept)

        written = between(
            self.cutover_adapter,
            "authenticatedCutoverResultWritten(",
            "authenticatedCutoverResultUncertain(",
        )
        uncertain = between(
            self.cutover_adapter,
            "authenticatedCutoverResultUncertain(",
            "ProductionRole1CutoverParkingAdapter::advanceOne(",
        )
        self.assertIn("impl_->advance_required = true", written)
        self.assertIn("impl_->uncertain_restart = true", uncertain)
        self.assertIn("impl_->advance_required = false", uncertain)

        advance = between(
            self.cutover_adapter,
            "ProductionRole1CutoverParkingAdapter::advanceOne(",
            "\n} // namespace production",
        )
        self.assertIn("impl_->heavyMemoryReady()", advance)
        self.assertNotIn("reserveHeavyMemory", advance)
        self.assertNotIn("heap_caps_malloc", advance)
        self.assertNotIn("heap_caps_free", advance)
        self.assertNotIn("heap_caps_get_largest_free_block", advance)

    def test_transport_journal_uses_one_explicit_bounded_owner(self) -> None:
        self.assertIn(
            "kRole1MigrationTransportJournalWorkingSetBytes = 8192",
            self.transport_journal_header,
        )
        self.assertIn(
            "Role1MigrationTransportJournalWorkingSet &working_set",
            self.transport_journal_header,
        )
        self.assertNotIn(
            "uint8_t *workspace", self.transport_journal_header
        )
        self.assertIn(
            "Role1MigrationTransportJournalWorkingSet "
            "transport_journal_working",
            self.subsystem,
        )
        self.assertIn(
            "transport_journal(transport_journal_working)",
            self.subsystem,
        )
        self.assertIn(
            "transport_observer(transport_journal_working)",
            self.subsystem,
        )
        self.assertIn(
            "transport_journal_working, working.core",
            self.subsystem,
        )
        load = between(
            self.transport_journal,
            "AtomicRole1MigrationTransportJournal::load(",
            "AtomicRole1MigrationTransportJournal::commitCandidate(",
        )
        commit = between(
            self.transport_journal,
            "AtomicRole1MigrationTransportJournal::commitCandidate(",
            "AtomicRole1MigrationTransportJournal::currentInputMatchStatus(",
        )
        self.assertIn("JournalWorkingLease<JournalLoadWorkingSet>", load)
        self.assertIn("JournalWorkingLease<JournalCommitWorkingSet>", commit)
        observer = between(
            self.transport_journal,
            "Role1MigrationTransportJournalStrictObserver::observe(",
            "AtomicRole1MigrationTransportJournal::\n"
            "AtomicRole1MigrationTransportJournal(",
        )
        self.assertEqual(load.count("observeDurableJournal("), 1)
        self.assertEqual(observer.count("observeDurableJournal("), 1)
        self.assertIn("observation.recoverable_peer", observer)
        self.assertIn("Role1MigrationTransportStatus::ImpossibleHistory", observer)
        self.assertNotIn("transport_rebind_required_", observer)
        self.assertNotIn("bound_store_", observer)
        self.assertNotIn("current_", observer)
        self.assertIn("transport_rebind_required_ = true", load)
        self.assertNotIn("heap_caps_malloc", load + commit)
        self.assertNotIn("malloc(", load + commit)

    def test_role2_pending_start_cache_is_preallocated_and_fully_scrubbed(self) -> None:
        working = between(
            self.main,
            "struct RescuePendingStartWorkingSet final",
            "RescuePendingStartWorkingSet rescue_pending_start_working",
        )
        self.assertIn(
            "alignas(EspOtaCoordinatorPlatform) uint8_t", working
        )
        self.assertIn("constructObservationPlatform()", working)
        self.assertIn("observation_platform->endScratchSession()", working)
        self.assertIn(
            "observation_platform->~EspOtaCoordinatorPlatform()", working
        )
        self.assertLess(
            working.index("observation_platform->endScratchSession()"),
            working.index(
                "observation_platform->~EspOtaCoordinatorPlatform()"
            ),
        )
        self.assertIn(
            "CryptoProvider::secureZero(\n"
            "            observation_platform_storage",
            working,
        )
        self.assertIn("observation_platform = nullptr", working)
        self.assertIn("CryptoProvider::secureZero(&protected_root", working)
        self.assertIn("CryptoProvider::secureZero(&observation", working)
        self.assertIn("OtaJournalRecord migration_preflight_journal", working)
        self.assertIn("&migration_preflight_journal,", working)

        setup = self.main[
            self.main.index("void setup()") : self.main.index("void loop()")
        ]
        self.assertNotIn(
            "V5ProtectedRootObservation v5_protected_root", setup
        )
        self.assertIn(
            "V5ProtectedRootObservation &v5_protected_root =\n"
            "            rescue_pending_start_working.protected_root;",
            setup,
        )
        setup_consume = setup.index("ota_boot_guard.beginV5Maintenance(")
        setup_scrub = setup.index(
            "rescue_pending_start_working.clear();", setup_consume
        )
        legacy_branch = setup.index(
            "} else if ((protected_root ==", setup_scrub
        )
        self.assertLess(setup_consume, setup_scrub)
        self.assertLess(setup_scrub, legacy_branch)
        self.assertIn(
            "OtaJournalRecord &migration_preflight_journal =\n"
            "        rescue_pending_start_working.migration_preflight_journal;",
            setup,
        )
        decoded_guard = between(
            self.main,
            "class SetupDecodedStateFailureGuard final",
            "#endif\n\n#if RANGELINK_OTA_IMAGE_ROLE == 1",
        )
        self.assertIn("rescue_pending_start_working.clear()", decoded_guard)

        helper = between(
            self.main,
            "void completePendingRescueStart(uint64_t now_ms)",
            "#endif\n\n#if RANGELINK_OTA_IMAGE_ROLE == 1",
        )
        self.assertIn("rescue_pending_start_working.active", helper)
        self.assertIn("~AttemptCleanup()", helper)
        self.assertIn("rescue_pending_start_working.clear()", helper)
        self.assertIn("constructObservationPlatform()", helper)
        self.assertIn(
            "prepareFreshMaintenanceObservationPlatform(", helper
        )
        self.assertLess(
            helper.index("constructObservationPlatform()"),
            helper.index("prepareFreshMaintenanceObservationPlatform("),
        )
        self.assertLess(
            helper.index("prepareFreshMaintenanceObservationPlatform("),
            helper.index("observation_platform->beginV5Maintenance("),
        )
        service_start = between(
            helper,
            "migration_boot_guard.startRescueMaintenanceService(",
            "scrubDecodedRuntimeState();",
        )
        self.assertIn(
            "fresh_observation,\n            ota_boot_guard, wifi,",
            service_start,
        )

        loop = self.main[self.main.index("void loop()") :]
        role2 = between(
            loop,
            "#if RANGELINK_OTA_IMAGE_ROLE == 2",
            "#elif RANGELINK_OTA_IMAGE_ROLE == 1",
        )
        self.assertIn("completePendingRescueStart(now_ms)", role2)
        self.assertNotIn("V5ProtectedRootObservation fresh_", role2)
        self.assertNotIn("OtaBootObservation fresh_", role2)
        self.assertNotIn("EspOtaCoordinatorPlatform observation_", role2)


if __name__ == "__main__":
    unittest.main()
