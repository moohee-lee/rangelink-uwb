#!/usr/bin/env python3
"""Source-bound checks for the allocation-free production LAN RX path."""

from __future__ import annotations

import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
PROTOCOL_HEADER = ROOT / (
    "firmware/lib/rangelink_production/src/"
    "rangelink_production/lan_protocol.h"
)
PROTOCOL_SOURCE = ROOT / "firmware/lib/rangelink_production/src/lan_protocol.cpp"
PLATFORM_SOURCE = ROOT / "firmware/lib/rangelink_production/src/platform_lan.cpp"
JOURNAL_SOURCE = ROOT / (
    "firmware/lib/rangelink_production/src/lan_receipt_journal.cpp"
)
CUTOVER_SOURCE = ROOT / (
    "firmware/lib/rangelink_production/src/"
    "platform_role1_cutover_parking_adapter.cpp"
)
MIGRATION_WORKSPACE_HEADER = ROOT / (
    "firmware/lib/rangelink_production/src/"
    "rangelink_production/role1_migration_exact_write_pump.h"
)
MIGRATION_CLIENT = ROOT / "firmware/scripts/role1_migration_client.py"
CONTRACT = ROOT / "protocol/contract.json"


def extract_block(source: str, marker: str) -> str:
    start = source.index(marker)
    brace = source.index("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start : index + 1]
    raise AssertionError(f"unterminated source block: {marker}")


def constant(header: str, name: str) -> int:
    match = re.search(
        rf"constexpr size_t {re.escape(name)} = ([0-9]+);", header
    )
    if match is None:
        raise AssertionError(f"missing exact constant: {name}")
    return int(match.group(1))


class ProductionLanInboundBufferTest(unittest.TestCase):
    def setUp(self) -> None:
        self.header = PROTOCOL_HEADER.read_text(encoding="utf-8")
        self.protocol = PROTOCOL_SOURCE.read_text(encoding="utf-8")
        self.platform = PLATFORM_SOURCE.read_text(encoding="utf-8")
        self.journal = JOURNAL_SOURCE.read_text(encoding="utf-8")
        self.cutover = CUTOVER_SOURCE.read_text(encoding="utf-8")
        self.contract = json.loads(CONTRACT.read_text(encoding="utf-8"))

    def test_schema_and_encoders_fit_the_sealed_arena(self) -> None:
        inbound_cap = constant(
            self.header, "kProductionLanInboundFrameBytes"
        )
        self.assertEqual(inbound_cap, 4096)
        manifest_match = re.search(
            r"constexpr size_t kOtaManifestV2Bytes = ([0-9]+);",
            (ROOT / (
                "firmware/lib/rangelink_production/src/"
                "rangelink_production/signed_ota.h"
            )).read_text(encoding="utf-8"),
        )
        self.assertIsNotNone(manifest_match)
        manifest_text = "A" * ((int(manifest_match.group(1)) * 8 + 5) // 6)
        self.assertEqual(len(manifest_text), 256)

        identifier = "A" * 21 + "Q"
        token = "A" * 42 + "Q"
        uuid = "ffffffff-ffff-4fff-bfff-ffffffffffff"
        maximum_u64 = "18446744073709551615"
        base = {
            "protocol": {"major": 2, "minor": 0},
            "type": "",
            "messageId": uuid,
            "correlationId": None,
            "boardId": identifier,
            "pairingCredentialId": identifier,
            "keyId": "4294967295",
            "epoch": maximum_u64,
            "sequence": maximum_u64,
            "sessionNonce": identifier,
            "sentAtMs": "18446744073709551614",
            "expiresAtMs": maximum_u64,
            "payload": {},
        }
        schemas = self.contract["v2"]["lan"]["payload_schemas"]
        self.assertEqual(
            schemas["threshold.set"]["thresholdMm"]["maximum"], 30000
        )
        self.assertEqual(
            max(
                schemas["registration.decision"]["action"]["values"],
                key=len,
            ),
            "approve",
        )
        payloads = {
            "pairing.claim.request": {
                "pairingCredentialId": identifier,
                "claimCode": identifier,
                "challengeNonce": identifier,
                "supportedProtocol": {"major": 2, "minor": 0},
            },
            "hello.request": {
                "pairingCredentialId": identifier,
                "controllerProof": token,
                "challengeNonce": identifier,
                "supportedProtocol": {"major": 2, "minor": 0},
            },
            "registration.decision": {
                "recordId": uuid,
                "decisionId": uuid,
                "registrationId": identifier,
                "deviceId": identifier,
                "action": "approve",
                "expectedStatusGeneration": maximum_u64,
                "policyRevision": maximum_u64,
            },
            "threshold.set": {
                "recordId": uuid,
                "requestId": uuid,
                "registrationId": identifier,
                "deviceId": identifier,
                "thresholdMm": 30000,
                "expectedStatusGeneration": maximum_u64,
                "policyRevision": maximum_u64,
            },
            "migration.open": {
                "pairingCredentialId": identifier,
                "controllerProof": token,
                "challengeNonce": identifier,
                "supportedProtocol": {"major": 2, "minor": 0},
                "credentialGeneration": "4294967295",
                "campaignOperationId": uuid,
                "attemptOperationId": uuid,
                "signedManifest": manifest_text,
            },
            "migration.resume": {
                "pairingCredentialId": identifier,
                "controllerProof": token,
                "challengeNonce": identifier,
                "supportedProtocol": {"major": 2, "minor": 0},
                "credentialGeneration": "4294967295",
                "campaignOperationId": uuid,
                "attemptOperationId": uuid,
                "signedManifest": manifest_text,
            },
            "migration.cutover": {
                "pairingCredentialId": identifier,
                "controllerProof": token,
                "challengeNonce": identifier,
                "supportedProtocol": {"major": 2, "minor": 0},
                "credentialGeneration": "4294967295",
                "campaignOperationId": uuid,
                "attemptOperationId": uuid,
                "signedOperationalManifest": manifest_text,
            },
        }
        expected = {
            "pairing.claim.request": (
                "kProductionLanPairingClaimMaximumBytes",
                549,
            ),
            "hello.request": ("kProductionLanHelloMaximumBytes", 615),
            "registration.decision": (
                "kProductionLanRegistrationDecisionMaximumBytes",
                717,
            ),
            "threshold.set": (
                "kProductionLanThresholdSetMaximumBytes",
                709,
            ),
            "migration.open": (
                "kProductionLanMigrationOpenMaximumBytes",
                1049,
            ),
            "migration.resume": (
                "kProductionLanMigrationResumeMaximumBytes",
                1051,
            ),
            "migration.cutover": (
                "kProductionLanMigrationCutoverMaximumBytes",
                1063,
            ),
        }
        observed: dict[str, int] = {}
        for message_type, payload in payloads.items():
            envelope = dict(base)
            envelope["type"] = message_type
            envelope["payload"] = payload
            if message_type == "pairing.claim.request":
                envelope["keyId"] = "0"
                envelope["epoch"] = "0"
                envelope["sequence"] = "0"
            length = len(
                json.dumps(
                    envelope,
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                ).encode("utf-8")
            )
            name, exact = expected[message_type]
            self.assertEqual(length, exact)
            self.assertEqual(constant(self.header, name), exact)
            self.assertLessEqual(length, inbound_cap)
            observed[message_type] = length
        self.assertEqual(max(observed, key=observed.get), "migration.cutover")
        self.assertEqual(max(observed.values()), 1063)

        client = MIGRATION_CLIENT.read_text(encoding="utf-8")
        for field in (
            '"migration.open"',
            '"migration.resume"',
            '"migration.cutover"',
            '"signedManifest"',
            '"signedOperationalManifest"',
        ):
            self.assertIn(field, client)
        self.assertIn('separators=(",", ":")', client)

    def test_tls_receiver_has_no_per_frame_allocation_or_alias_overlap(self) -> None:
        pump = extract_block(self.platform, "bool pumpRead()")
        clear = extract_block(self.platform, "void clearRx()")
        loop = extract_block(
            self.platform,
            "void runLoop(\n        uint64_t monotonic_ms,",
        )
        impl_start = self.platform.index("struct ProductionLanBridge::Impl")
        impl_end = self.platform.index(
            "ProductionLanBridge::ProductionLanBridge()", impl_start
        )
        impl = self.platform[impl_start:impl_end]

        # Failure diagnostics may report fragmentation in integration builds;
        # production admission must still never allocate by current heap size.
        production = re.sub(
            r"^#if defined\(RANGELINK_INTEGRATION\)\n(?:(?!^#(?:if|else|elif)).)*?^#endif\n",
            "", self.platform, flags=re.MULTILINE | re.DOTALL,
        )
        self.assertNotIn("heap_caps_get_largest_free_block", production)
        self.assertNotIn("heap_caps_malloc", pump)
        self.assertNotIn("heap_caps_aligned_alloc", pump)
        self.assertNotIn("heap_caps_free", pump)
        self.assertNotIn("heap_caps_malloc", clear)
        self.assertNotIn("heap_caps_aligned_alloc", clear)
        self.assertNotIn("heap_caps_free", clear)
        self.assertIn("inbound_frame.clear()", clear)
        self.assertIn("ProductionLanInboundFrame inbound_frame;", impl)
        self.assertIn("Role1MigrationTransportWireWorkspace tx_workspace;", impl)
        self.assertNotIn("union", impl)
        # The exact 20 KiB raw bank reserves padding for std::align. Never
        # placement-construct directly on an ordinary 4-byte heap result.
        self.assertEqual(self.platform.count("heap_caps_malloc("), 1)
        self.assertEqual(self.platform.count("heap_caps_aligned_alloc("), 2)
        reserve = extract_block(self.platform, "bool ProductionLanBridge::ensureOwner()")
        self.assertIn("std::align(alignof(Impl), sizeof(Impl), aligned_storage, available)", reserve)
        self.assertIn("new (aligned_storage) Impl(*queue)", reserve)
        self.assertNotIn("new (storage) Impl", reserve)
        preflight = extract_block(
            self.platform,
            "bool ProductionLanBridge::preflightMaintenanceReceiptRecovery(",
        )
        self.assertLess(
            preflight.index("ensureOwner"),
            preflight.index("initializeReceiptState"),
        )
        begin = extract_block(self.platform, "bool ProductionLanBridge::begin(")
        self.assertNotIn("heap_caps_aligned_alloc", begin)
        self.assertLess(
            begin.index("receipt_preflight_complete"),
            begin.index("startServer"),
        )
        sticky = extract_block(
            self.platform,
            "bool ProductionLanBridge::beginStickyRole1Migration(",
        )
        self.assertNotIn("heap_caps_malloc", sticky)
        self.assertNotIn("heap_caps_aligned_alloc", sticky)
        self.assertIn("impl_ == nullptr", sticky)

        read = pump.index("esp_tls_conn_read")
        commit = pump.index("inbound_frame.commit", read)
        reject = pump.index("InvalidLength", commit)
        process = pump.index("processFrame", reject)
        release = pump.index("complete.reset()", process)
        self.assertLess(read, commit)
        self.assertLess(commit, reject)
        self.assertLess(reject, process)
        self.assertLess(process, release)
        self.assertIn("closeClientAfterPeerFailure()", pump[reject:process])
        self.assertIn("inbound_frame.processing()", loop)
        self.assertIn("runtime_faulted = true", loop)

        parser = extract_block(
            self.protocol,
            "LanStatus parseLanEnvelope(",
        )
        self.assertIn("kProductionLanInboundFrameBytes", parser)
        self.assertIn("CryptoProvider::secureZero(body_", self.protocol)
        self.assertIn("state_ == State::Processing", self.protocol)
        close_client = extract_block(self.platform, "void closeClient(")
        stop_server = extract_block(self.platform, "void stopServer()")
        self.assertLess(close_client.index("clearRx()"), close_client.index("shutdown("))
        self.assertIn("closeClient()", stop_server)

    def test_fragmented_heap_reservation_is_atomic_and_scrubbed(self) -> None:
        reserve = extract_block(self.platform, "bool ProductionLanBridge::ensureOwner()")
        self.assertIn("sizeof(Impl) == 20344U", reserve)
        self.assertIn("sizeof(LanAuxiliaryStorage) == 1728U", reserve)
        self.assertIn("sizeof(Impl) + alignof(Impl) - 1U <= kLanOwnerStorageBytes", reserve)
        self.assertEqual(reserve.count("MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT"), 2)
        self.assertNotIn("MALLOC_CAP_SPIRAM", reserve)
        self.assertIn("kLanOwnerStorageBytes = kPersistentImageMaximumBytes", self.platform)
        self.assertIn("owner->allocation_base = storage", reserve)
        self.assertIn("secureZero(storage, kLanOwnerStorageBytes)", self.platform)
        self.assertNotIn("heap_caps_free(impl_)", self.platform)
        failed = extract_block(reserve, "if (queue_storage == nullptr)")
        self.assertIn("secureZero(storage, kLanOwnerStorageBytes)", failed)
        self.assertIn("heap_caps_free(storage)", failed)
        self.assertIn("return false", failed)
        self.assertNotIn("impl_ =", failed)
        self.assertLess(reserve.index("if (queue_storage == nullptr)"), reserve.index("impl_ = owner"))
        for entry in ("preflightMaintenanceReceiptRecovery", "attachRole1MigrationTransport",
                      "attachRole1CutoverParkingIngress"):
            block = extract_block(self.platform, f"bool ProductionLanBridge::{entry}(")
            self.assertIn("if (!ensureOwner())", block)
        destroy = extract_block(self.platform, "~Impl()")
        self.assertLess(destroy.index("stopServer()"), destroy.index("heap_caps_free(&auxiliary)"))
        self.assertLess(destroy.index("secureZero(&auxiliary, sizeof(auxiliary))"),
                        destroy.index("heap_caps_free(&auxiliary)"))
        self.assertIn("bindBridgeOwnedWorkspace(impl_->tx_workspace)", self.platform)

    def test_tls_finalize_cleanup_pending_is_never_acknowledged(self) -> None:
        rotation = extract_block(
            self.platform, "void processTlsIdentityRotation("
        )
        finalize = rotation.index("finalizeTlsIdentityRuntime(")
        status_gate = rotation.index(
            "if (advanced != TlsIdentityRuntimeStatus::Advanced)", finalize
        )
        receipt = rotation.index("recordInboundResult(", status_gate)

        # Finalization may have durably committed the new root while the old
        # credential erase is still pending.  That ambiguous terminal state
        # must close without a success receipt, so the controller retries and
        # boot reconciliation can finish the idempotent erase.
        self.assertLess(finalize, status_gate)
        self.assertLess(status_gate, receipt)
        self.assertIn("closeClient()", rotation[status_gate:receipt])
        self.assertNotIn("CleanupPending", rotation[status_gate:receipt])

    def test_raw_migration_stream_and_exact_write_budget_remain_separate(self) -> None:
        migration_loop = extract_block(self.platform, "void runMigrationLoop()")
        self.assertIn("kTlsReadChunkBytes", migration_loop)
        self.assertIn("migration_transport->receiveRaw", migration_loop)
        self.assertIn("tx_buffer", migration_loop)
        self.assertNotIn("inbound_frame", migration_loop)
        workspace = MIGRATION_WORKSPACE_HEADER.read_text(encoding="utf-8")
        capacity = constant(workspace, "kRole1MigrationExactWriteMaximumWireBytes")
        lan = self.contract["v2"]["lan"]
        self.assertEqual(capacity, 8192)
        self.assertEqual(
            capacity, lan["limits"]["production_outbound_minimum_frame_bytes"],
        )
        vectors = json.loads((ROOT / "protocol/fixtures/lan_frame_budget_vectors.json")
                             .read_text(encoding="utf-8"))["vectors"]
        largest_frame = max(item["canonical_json_bytes"] for item in vectors)
        self.assertLessEqual(largest_frame + lan["framing"]["length_prefix_bytes"], capacity)
        # The exact-write pump borrows the existing TX view; it must neither
        # introduce a second 8 KiB image nor accept a frame beyond that view.
        self.assertIn("const uint8_t *wire_bytes_;", workspace)
        self.assertNotRegex(workspace, r"uint8_t\s+wire_bytes_\s*\[")
        pump = (ROOT / "firmware/lib/rangelink_production/src/role1_migration_exact_write_pump.cpp")
        begin = extract_block(pump.read_text(encoding="utf-8"),
                              "Role1MigrationExactWritePumpStatus Role1MigrationExactWritePump::begin(")
        self.assertIn("wire_length > kRole1MigrationExactWriteMaximumWireBytes", begin)

    def test_upgrade_control_never_consumes_application_replay_floors(self) -> None:
        envelope = extract_block(
            self.platform, "bool makeUpgradeControlEnvelope("
        )
        control = extract_block(
            self.platform, "void processUpgradeControl("
        )
        hello = extract_block(self.platform, "void processHello(")
        completion = extract_block(self.platform, "void onTxComplete(")
        prepare = extract_block(
            self.journal,
            "LanReceiptJournalStatus AtomicLanReceiptJournal::prepareTarget(",
        )
        activate = extract_block(
            self.journal,
            "LanReceiptJournalStatus AtomicLanReceiptJournal::activateTarget(",
        )

        self.assertIn("kLanControlSequence", envelope)
        self.assertNotIn("takeTransmitSequence", envelope)
        self.assertNotIn("recordInboundResult", control)
        self.assertNotIn("inspectLanReplay", control)
        self.assertNotIn("next_receive_sequence", control)
        self.assertNotIn("next_transmit_sequence", control)
        self.assertIn("receipt_journal.prepareTarget", control)
        self.assertIn("receipt_journal.activateTarget", control)
        self.assertIn("close_after_hello_result = true", control)
        self.assertIn("processUpgradeControl(envelope, request)", hello)
        self.assertIn("inspectLanReplay", hello)
        self.assertNotIn("allowLanHelloReceiveFloorCatchUp", self.platform)
        self.assertIn("if (close_after_hello_result)", completion)
        self.assertIn("transitionEqual", prepare)
        self.assertIn("transitionEqual", activate)

    def test_only_fresh_authenticated_application_hello_can_recover_a_gap(self) -> None:
        hello = extract_block(self.platform, "void processHello(")
        begin_result = extract_block(
            self.platform, "bool beginApplicationHelloResult("
        )
        authenticated = extract_block(
            self.platform, "void processAuthenticated("
        )

        # Schema and token authentication, negotiated transition state, and
        # freshness all precede replay-gap admission.
        self.assertLess(hello.index("parseHelloRequest"),
                        hello.index("authenticateHelloRequest"))
        self.assertLess(hello.index("authenticateHelloRequest"),
                        hello.index("planLanMinorHello"))
        self.assertLess(hello.index("planLanMinorHello"),
                        hello.index("validateLanFreshness"))
        self.assertLess(hello.index("validateLanFreshness"),
                        hello.index("inspectLanReplay"))
        self.assertLess(hello.index("inspectLanReplay"),
                        hello.index("canRecoverAuthenticatedLanHelloGap"))

        # The stale descriptors and receive floor are replaced in-memory only
        # on that admitted branch. recordInboundResult commits the new result
        # and floor before beginTx exposes a response byte.
        self.assertIn("replay == LanReplayDisposition::OutOfOrder",
                      begin_result)
        self.assertIn("memset(state->lan_results", begin_result)
        self.assertIn("state->pairing.next_receive_sequence =",
                      begin_result)
        self.assertLess(begin_result.index("recordInboundResult"),
                        begin_result.index("beginTx"))

        # Commands retain strict next-or-exact-cached semantics; no generic
        # forward-gap recovery is reachable from the authenticated dispatcher.
        self.assertIn("replay != LanReplayDisposition::NewRequest",
                      authenticated)
        self.assertIn("replay != LanReplayDisposition::CachedDuplicate",
                      authenticated)
        self.assertNotIn("canRecoverAuthenticatedLanHelloGap", authenticated)

    def test_direct_maintenance_admission_is_durable_and_app_floor_independent(self) -> None:
        frame = extract_block(self.platform, "void processFrame(")
        opened = extract_block(self.platform, "void processMaintenanceOpen(")
        cutover = extract_block(
            self.platform, "void processMaintenanceCutover("
        )
        maintenance_envelope = extract_block(
            self.platform, "bool makeMaintenanceEnvelope("
        )
        admitted = extract_block(
            self.journal,
            "LanReceiptJournalStatus AtomicLanReceiptJournal::admitMaintenanceRequest(",
        )
        maintenance_available = extract_block(
            self.platform, "bool maintenancePlaneAvailable() const"
        )
        run_loop = extract_block(
            self.platform,
            "void runLoop(\n        uint64_t monotonic_ms,",
        )

        self.assertIn("ClientPhase::AwaitingAuthentication", frame)
        self.assertIn("processMaintenanceOpen(envelope, body, length, true)", frame)
        self.assertIn("processMaintenanceCutover(envelope, body, length, true)", frame)
        for handler, downstream in (
            (opened, "acceptNormalAuthenticatedOpen"),
            (cutover, "acceptAuthenticatedCutover"),
        ):
            self.assertLess(handler.index("validateLanFreshness"),
                            handler.index("authenticateMigration"))
            self.assertLess(handler.index("authenticateMigration"),
                            handler.index("hashTransportEnvelope"))
            self.assertLess(handler.index("admitDirectMaintenanceRequest"),
                            handler.index(downstream))
            self.assertLess(handler.index(downstream),
                            handler.index(
                                "completePendingMaintenanceAdmission"
                            ))
            self.assertNotIn("recordInboundResult", handler)
            self.assertNotIn("next_receive_sequence =", handler)
        self.assertLess(
            opened.index("preflightNormalAuthenticatedOpen"),
            opened.index("admitDirectMaintenanceRequest"),
        )
        self.assertLess(
            cutover.index("preflightAuthenticatedCutover"),
            cutover.index("admitDirectMaintenanceRequest"),
        )
        self.assertNotIn("takeTransmitSequence", maintenance_envelope)
        self.assertNotIn("active_protocol_minor", maintenance_envelope)
        self.assertIn("hasRetainedEntries", maintenance_available)
        self.assertIn("hasRetainedEntries", admitted)
        self.assertIn("committed = commit(", admitted)
        self.assertIn("store, scratch_record_", admitted)
        self.assertIn("next_maintenance_receive_sequence", admitted)
        self.assertNotIn("allow_forward_gap", admitted)
        self.assertIn(
            "requested.request_sequence <\n"
            "            record_.next_maintenance_receive_sequence",
            admitted,
        )
        self.assertIn(
            "kLanMaintenanceMaximumAuthenticatedForwardGap", admitted
        )
        self.assertIn("LanMaintenanceAdmissionStage::AdmittedPending",
                      self.journal)
        self.assertIn("completeMaintenanceAdmission", self.journal)
        self.assertIn("abortPendingMaintenanceAdmission", self.journal)

        # Once downstream has been entered, an uncertain receipt terminal
        # commit forces abandon + frozen scrub + restart before the normal LAN
        # success state can be exposed. The loop services this latch even when
        # the receipt fault has also raised runtime_faulted.
        self.assertLess(
            opened.index("reportMaintenanceAdmissionFinalizationFailure"),
            opened.index("client_phase = ClientPhase::Migration"),
        )
        self.assertLess(
            opened.index("reportMaintenanceAdmissionFinalizationFailure"),
            opened.index("completeFrozenMigrationShutdown()"),
        )
        self.assertLess(
            run_loop.index("migration_transport->frozenShutdownRequired()"),
            run_loop.index("!server_running || runtime_faulted"),
        )

        cutover_accept = extract_block(
            self.cutover,
            "ProductionRole1CutoverParkingAdapter::acceptAuthenticatedCutover(",
        )
        self.assertLess(cutover_accept.index("known_ingress_plane"),
                        cutover_accept.index("reserveHeavyMemory"))
        self.assertIn(
            "Role1MaintenanceIngressPlane::DirectMaintenanceSession ||",
            cutover_accept,
        )
        self.assertIn(
            "reparsed.sequence ==\n"
            "             impl_->state->pairing.next_receive_sequence",
            cutover_accept,
        )


if __name__ == "__main__":
    unittest.main()
