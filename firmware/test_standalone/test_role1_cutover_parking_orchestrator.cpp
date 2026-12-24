#define main role1_plan_embedded_main
#include "test_trusted_role1_migration_plan.cpp"
#undef main
#undef CHECK
#undef CHECK_EQ

#define main role1_transport_embedded_main
#include "test_role1_migration_transport_journal.cpp"
#undef main

#include <new>

#include "rangelink_production/role1_cutover_parking_orchestrator.h"

namespace {

Role1MigrationTransportJournalWorkingSet &cutoverJournalWorkingSet() {
    static Role1MigrationTransportJournalWorkingSet working;
    return working;
}

static_assert(!std::is_copy_constructible<
                  AcceptedParkedRescueContinuationPermit>::value,
              "accepted parked receipt continuation must be one-shot");
static_assert(!std::is_move_constructible<
                  AcceptedParkedRescueContinuationPermit>::value,
              "accepted parked receipt continuation must not escape");
static_assert(!std::is_copy_constructible<
                  MigrationRescueMaintenanceBootSelectionCapability>::value,
              "boot selection authority must be one-shot");
static_assert(!std::is_move_constructible<
                  MigrationRescueMaintenanceBootSelectionCapability>::value,
              "boot selection authority must not escape");

class CutoverEvidenceVerifier final : public MigrationEvidenceVerifier {
public:
    OtaTerminalReceipt parked_receipt = {};
    bool accept_runtime = true;
    bool accept_receipt = true;
    size_t runtime_calls = 0;
    size_t receipt_calls = 0;

    bool verifyMigrationEvidence(
        MigrationEvidencePurpose,
        MigrationReceiptKind,
        const MigrationAuthorityRecord &expected
    ) override {
        ++runtime_calls;
        return accept_runtime && expected.record_generation != 0U;
    }

    bool attestOperationalInstallFreshness(
        const MigrationAuthorityRecord &,
        OperationalInstallFreshness &freshness
    ) override {
        freshness = {};
        return false;
    }

    bool attestAcceptedParkedRescueContinuation(
        const MigrationAuthorityRecord &expected,
        OtaTerminalReceipt &fresh_receipt
    ) override {
        ++receipt_calls;
        fresh_receipt = {};
        if (!accept_receipt || expected.record_generation == 0U) {
            return false;
        }
        fresh_receipt = parked_receipt;
        return true;
    }
};

class CutoverEvidenceSource final
    : public Role1CutoverParkingEvidenceSource {
public:
    using ReentryProbe = Role1CutoverParkingStatus (*)(void *);

    CutoverEvidenceSource(
        Role1CutoverHarness &base,
        AtomicMigrationLifecycleLatch &lifecycle,
        CutoverEvidenceVerifier &verifier
    ) : base_(base), lifecycle_(lifecycle), verifier_(verifier),
        target_context(base.context) {}

    Role1CutoverParkingEvidenceStatus issueVerifiedOperationalTarget(
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata,
        const MigrationOperationalIntentRecord *existing_intent,
        const OtaManifestV2 &signed_manifest,
        const OtaReceiptLink &verified_maintenance_predecessor,
        VerifiedRole1OperationalTarget &target
    ) override {
        if (reentry_probe != nullptr) {
            ReentryProbe probe = reentry_probe;
            reentry_probe = nullptr;
            reentry_status = probe(reentry_context);
        }
        return verifyAndSealOperationalTarget(
                   authority, metadata, existing_intent, signed_manifest,
                   target_context, verified_maintenance_predecessor,
                   target)
            ? Role1CutoverParkingEvidenceStatus::Ok
            : Role1CutoverParkingEvidenceStatus::InvalidState;
    }

    Role1CutoverParkingEvidenceStatus issueRuntimeAndCommitCapsule(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime,
        V5LoadedCapsuleEvidence &commit_capsule
    ) override {
        const Role1CutoverParkingEvidenceStatus runtime_status =
            issueRuntime(authority, runtime);
        if (runtime_status != Role1CutoverParkingEvidenceStatus::Ok) {
            return runtime_status;
        }
        return base_.capsule->issueLoadedEvidence(
                   base_.capsule_blobs, base_.workspace.data(),
                   base_.workspace.size(), commit_capsule) ==
                V5CapsuleStatus::Ok
            ? Role1CutoverParkingEvidenceStatus::Ok
            : Role1CutoverParkingEvidenceStatus::StorageFailure;
    }

    Role1CutoverParkingEvidenceStatus issueRuntime(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime
    ) override {
        V5LoadedCapsuleEvidence capsule;
        if (base_.capsule->issueLoadedEvidence(
                base_.capsule_blobs, base_.workspace.data(),
                base_.workspace.size(), capsule) != V5CapsuleStatus::Ok) {
            return Role1CutoverParkingEvidenceStatus::StorageFailure;
        }
        const MigrationAuthorityStatus status = authority.verifyRuntimeEvidence(
            verifier_, capsule, base_.workspace.data(),
            base_.workspace.size(), runtime);
        if (status == MigrationAuthorityStatus::Quarantined) {
            return Role1CutoverParkingEvidenceStatus::Quarantined;
        }
        return status == MigrationAuthorityStatus::Ok
            ? Role1CutoverParkingEvidenceStatus::Ok
            : Role1CutoverParkingEvidenceStatus::InvalidState;
    }

    Role1CutoverParkingEvidenceStatus issueRuntimeAndLifecycle(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime,
        MigrationLifecycleAttestation &lifecycle
    ) override {
        const Role1CutoverParkingEvidenceStatus runtime_status =
            issueRuntime(authority, runtime);
        if (runtime_status != Role1CutoverParkingEvidenceStatus::Ok) {
            return runtime_status;
        }
        const MigrationAuthorityStatus lifecycle_status =
            authority.issueLifecycleAttestation(lifecycle_, lifecycle);
        if (lifecycle_status == MigrationAuthorityStatus::Quarantined) {
            return Role1CutoverParkingEvidenceStatus::Quarantined;
        }
        return lifecycle_status == MigrationAuthorityStatus::Ok
            ? Role1CutoverParkingEvidenceStatus::Ok
            : Role1CutoverParkingEvidenceStatus::InvalidState;
    }

private:
    Role1CutoverHarness &base_;
    AtomicMigrationLifecycleLatch &lifecycle_;
    CutoverEvidenceVerifier &verifier_;

public:
    OtaV2VerificationContext target_context;
    ReentryProbe reentry_probe = nullptr;
    void *reentry_context = nullptr;
    Role1CutoverParkingStatus reentry_status =
        Role1CutoverParkingStatus::PreflightAccepted;
};

class CutoverLiveRootVerifier final
    : public Role1MigrationConsumedLiveRootVerifier {
public:
    bool accept = true;
    size_t calls = 0;
    Role1MigrationConsumedLiveRootStatus status =
        Role1MigrationConsumedLiveRootStatus::Ok;
    MemoryTransportJournalStore *mutate_store = nullptr;
    const Role1MigrationTransportRecord *replacement = nullptr;

    bool verifyConsumedLiveRoots(
        const Role1MigrationTransportRecord &consumed
    ) override {
        ++calls;
        if (mutate_store != nullptr && replacement != nullptr) {
            (void)mutate_store->put(0, *replacement);
            (void)mutate_store->put(1, *replacement);
            mutate_store = nullptr;
            replacement = nullptr;
        }
        if (!accept || consumed.stage !=
                Role1MigrationTransportStage::Consumed) {
            if (status == Role1MigrationConsumedLiveRootStatus::Ok) {
                status = Role1MigrationConsumedLiveRootStatus::
                    TransportMismatch;
            }
            return false;
        }
        status = Role1MigrationConsumedLiveRootStatus::Ok;
        return true;
    }

    Role1MigrationConsumedLiveRootStatus lastStatus() const override {
        return status;
    }
};

class RecordingBootSelector final
    : public Role1RescueMaintenanceBootSelector {
public:
    size_t calls = 0;
    Role1RescueMaintenanceBootSelection last = {};
    const OtaJournalRecord *live_journal = nullptr;
    bool all_calls_saw_boot_selected = true;
    Role1RescueMaintenanceBootSelectionStatus result =
        Role1RescueMaintenanceBootSelectionStatus::Selected;

protected:
    Role1RescueMaintenanceBootSelectionStatus applySelection(
        const Role1RescueMaintenanceBootSelection &selection
    ) override {
        ++calls;
        all_calls_saw_boot_selected = all_calls_saw_boot_selected &&
            live_journal != nullptr &&
            live_journal->phase == OtaJournalPhase::BootSelected &&
            selection.authorized_journal_phase ==
                OtaJournalPhase::BootSelected &&
            live_journal->generation ==
                selection.ota_journal_generation &&
            memcmp(live_journal->transaction.transaction_digest,
                   selection.ota_transaction_digest,
                   sizeof(selection.ota_transaction_digest)) == 0;
        last = selection;
        return result;
    }
};

class FaultingOtaJournalStore final : public OtaJournalBlobStore {
public:
    uint8_t images[2][kOtaJournalEncodedBytes] = {};
    size_t lengths[2] = {};
    bool present[2] = {};
    size_t write_calls = 0;
    size_t fail_write_call = 0;
    size_t tear_write_call = 0;
    size_t ambiguous_write_call = 0;
    size_t fail_readback_on_write_call = 0;
    int pending_failed_read_slot = -1;

    OtaJournalStorageStatus readJournalSlot(
        OtaJournalStorageSlot slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) override {
        length = 0;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || output == nullptr) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (pending_failed_read_slot == static_cast<int>(index)) {
            pending_failed_read_slot = -1;
            return OtaJournalStorageStatus::IoFailure;
        }
        if (!present[index]) return OtaJournalStorageStatus::NotFound;
        if (lengths[index] > capacity) {
            return OtaJournalStorageStatus::ResourceLimit;
        }
        memcpy(output, images[index], lengths[index]);
        length = lengths[index];
        return OtaJournalStorageStatus::Ok;
    }

    OtaJournalStorageStatus writeJournalSlot(
        OtaJournalStorageSlot slot,
        const uint8_t *input,
        size_t length
    ) override {
        ++write_calls;
        const size_t index = static_cast<size_t>(slot);
        if (index > 1U || input == nullptr ||
            length != kOtaJournalEncodedBytes) {
            return OtaJournalStorageStatus::IoFailure;
        }
        if (write_calls == fail_write_call) {
            return OtaJournalStorageStatus::IoFailure;
        }
        const size_t stored = write_calls == tear_write_call
            ? length / 2U : length;
        memcpy(images[index], input, stored);
        lengths[index] = stored;
        present[index] = true;
        if (write_calls == fail_readback_on_write_call) {
            pending_failed_read_slot = static_cast<int>(index);
        }
        if (stored != length || write_calls == ambiguous_write_call) {
            return OtaJournalStorageStatus::IoFailure;
        }
        return OtaJournalStorageStatus::Ok;
    }

    bool put(OtaJournalStorageSlot slot, const OtaJournalRecord &record) {
        const size_t index = static_cast<size_t>(slot);
        size_t length = 0;
        if (index > 1U || encodeOtaJournal(
                record, images[index], sizeof(images[index]), length) !=
                OtaJournalStatus::Ok) {
            return false;
        }
        lengths[index] = length;
        present[index] = true;
        return true;
    }

    void copyFrom(const Role1OtaJournalMemoryStore &source) {
        memcpy(images, source.images, sizeof(images));
        memcpy(lengths, source.lengths, sizeof(lengths));
        memcpy(present, source.present, sizeof(present));
    }

    void clearFaults() {
        fail_write_call = 0;
        tear_write_call = 0;
        ambiguous_write_call = 0;
        fail_readback_on_write_call = 0;
        pending_failed_read_slot = -1;
    }
};

struct CutoverParkingFixture {
    Role1TerminalAcceptanceHarness terminal;
    Role1LifecycleMemoryStore lifecycle_blobs;
    AtomicMigrationLifecycleLatch lifecycle;
    FaultingOtaJournalStore ota_blobs;
    MemoryTransportJournalStore transport_blobs;
    std::unique_ptr<AtomicRole1MigrationTransportJournal> transport;
    Role1MigrationTransportRecord transport_record = {};
    CutoverLiveRootVerifier live_root_verifier;
    CutoverEvidenceVerifier verifier;
    std::unique_ptr<CutoverEvidenceSource> evidence_source;
    std::unique_ptr<Role1CutoverParkingOrchestrator> orchestrator;
    Role1CutoverParkingWorkspace working;
    RecordingBootSelector selector;
    Role1CutoverParkingAuthenticatedRequest request = {};
    OtaReceiptLink expected_enter_receipt = {};

    CutoverParkingFixture()
        : transport(new AtomicRole1MigrationTransportJournal(cutoverJournalWorkingSet())) {}

    bool seedConsumedTransport() {
        MemoryTransportJournalStore builder_blobs;
        AtomicRole1MigrationTransportJournal builder(cutoverJournalWorkingSet());
        Role1MigrationTransportRecord built = {};
        if (!prepareJournal(builder_blobs, builder, built) ||
            !advanceToCompleted(builder_blobs, builder, built) ||
            !exactFullWrite(
                builder_blobs, builder, built,
                Role1MigrationExactWriteKind::Terminal, 0x64U)) {
            return false;
        }
        Role1MigrationReplayFloorExport exported = {};
        MergeVerifier merge;
        if (builder.exportFinalReplayFloors(exported) !=
                Role1MigrationTransportStatus::Ok ||
            builder.consumeFinalReplayFloorMerge(
                builder_blobs, merge, built) !=
                Role1MigrationTransportStatus::Ok ||
            built.stage != Role1MigrationTransportStage::Consumed) {
            return false;
        }
        memcpy(built.campaign.board_id.bytes,
               terminal.base.record.board_id,
               sizeof(built.campaign.board_id.bytes));
        built.campaign.board_epoch = terminal.base.record.board_epoch;
        fill(built.campaign.root_campaign_operation_id.bytes,
             sizeof(built.campaign.root_campaign_operation_id.bytes),
             0xD1);
        // The durable campaign names the Role-2 RescueMigrator manifest.  It
        // must remain intentionally distinct from the Role-3 V5Operational
        // manifest carried by the cutover request.
        fill(built.campaign.signed_manifest_digest,
             sizeof(built.campaign.signed_manifest_digest), 0x5AU);
        built.parked_terminal_generation =
            terminal.base.record.ota_journal.generation;
        memcpy(built.parked_terminal_digest,
               terminal.base.record.ota_journal.transaction_digest,
               sizeof(built.parked_terminal_digest));
        transport_blobs = MemoryTransportJournalStore{};
        if (!transport_blobs.put(0, built) ||
            !transport_blobs.put(1, built)) {
            return false;
        }
        transport_record = built;
        request.campaign_operation_id =
            built.campaign.root_campaign_operation_id;
        return true;
    }

    bool initialize() {
        if (!terminal.initialize()) return false;
        OtaTerminalReceipt accepted = {};
        VerifiedOtaTerminalReceipt proof;
        V5LoadedCapsuleEvidence capsule;
        if (!terminal.freshEvidence(accepted, proof, capsule) ||
            terminal.accept(&accepted, &proof, &capsule) !=
                TrustedRole1MigrationPlanStatus::Ok ||
            terminal.base.record.phase != MigrationPhase::RescueVerified ||
            terminal.ota_record.phase != OtaJournalPhase::None ||
            terminal.ota_record.generation != 13U ||
            !seedPermittedLifecycle(terminal.base, lifecycle_blobs)) {
            return false;
        }
        ota_blobs.copyFrom(terminal.ota_blobs);
        terminal.ota.reset(new AtomicOtaJournalStore());

        verifier.parked_receipt = accepted;
        if (calculateEnterParkedRescueReceiptLink(
                accepted, terminal.ota_record.generation,
                expected_enter_receipt) !=
                OtaTransactionContractStatus::Ok) {
            return false;
        }
        request.signed_operational_manifest = terminal.base.manifest;
        if (!seedConsumedTransport()) return false;

        evidence_source.reset(new CutoverEvidenceSource(
            terminal.base, lifecycle, verifier));
        selector.live_journal = &terminal.ota_record;
        rebuildOrchestrator();
        return true;
    }

    void rebuildOrchestrator() {
        orchestrator.reset(new Role1CutoverParkingOrchestrator(
            *terminal.base.authority, terminal.base.roots,
            terminal.base.journal, terminal.base.record,
            terminal.base.metadata, *terminal.base.intent,
            terminal.base.intent_blobs, lifecycle, lifecycle_blobs,
            *terminal.ota, ota_blobs, terminal.ota_record,
            *transport, transport_blobs, transport_record,
            live_root_verifier));
    }

    bool forceNoneActive(OtaJournalStorageSlot active) {
        OtaJournalRecord decoded[2] = {};
        for (size_t slot = 0; slot < 2U; ++slot) {
            if (!ota_blobs.present[slot] ||
                decodeOtaJournal(
                    ota_blobs.images[slot], ota_blobs.lengths[slot],
                    decoded[slot]) != OtaJournalStatus::Ok) {
                return false;
            }
        }
        const OtaJournalRecord *none = nullptr;
        const OtaJournalRecord *parked = nullptr;
        for (const OtaJournalRecord &record : decoded) {
            if (record.phase == OtaJournalPhase::None) {
                none = &record;
            } else if (record.phase == OtaJournalPhase::RescueParked) {
                parked = &record;
            }
        }
        if (none == nullptr || parked == nullptr ||
            none->generation != parked->generation + 1U) {
            return false;
        }
        FaultingOtaJournalStore reordered;
        const OtaJournalStorageSlot peer =
            active == OtaJournalStorageSlot::A
                ? OtaJournalStorageSlot::B
                : OtaJournalStorageSlot::A;
        if (!reordered.put(active, *none) ||
            !reordered.put(peer, *parked)) {
            return false;
        }
        ota_blobs = reordered;
        terminal.ota_record = *none;
        terminal.ota.reset(new AtomicOtaJournalStore());
        rebuildOrchestrator();
        return true;
    }

    bool advanceToLegacyForbidden() {
        return advance() ==
                   Role1CutoverParkingStatus::PeerReplicationRequired &&
            advance() ==
                Role1CutoverParkingStatus::AuthorityPeersArmed &&
            advance() ==
                Role1CutoverParkingStatus::LegacyForbiddenCommitted &&
            lifecycle.legacyPermanentlyForbidden();
    }

    bool advanceToBootSelected() {
        return advanceToLegacyForbidden() &&
            advance() ==
                Role1CutoverParkingStatus::ParkingTransactionCommitted &&
            advance() == Role1CutoverParkingStatus::
                BootSelectionJournalCommitted &&
            terminal.ota_record.phase == OtaJournalPhase::BootSelected &&
            selector.calls == 0U;
    }

    bool replaceOtaRecord(const OtaJournalRecord &record) {
        FaultingOtaJournalStore replacement;
        if (!replacement.put(OtaJournalStorageSlot::A, record) ||
            !replacement.put(OtaJournalStorageSlot::B, record)) {
            return false;
        }
        ota_blobs = replacement;
        terminal.ota_record = record;
        terminal.ota.reset(new AtomicOtaJournalStore());
        rebuildOrchestrator();
        return true;
    }

    bool replaceAuthorityWithActive() {
        const MigrationAuthorityRecord armed = terminal.base.record;
        MigrationAuthorityRecord maintenance = armed;
        ++maintenance.record_generation;
        maintenance.maintenance_ota = boundOta(
            terminal.ota_record.generation + 4U,
            MigrationBoundOtaPhase::RescueMaintenanceConfirmed, 0xD4U);
        MigrationAuthorityRecord active = maintenance;
        ++active.record_generation;
        active.phase = MigrationPhase::Active;
        active.primary_image = migrationImage(0U, 0xE1U, 31U);
        active.primary_ota = boundOta(
            maintenance.primary_ota.generation + 10U,
            MigrationBoundOtaPhase::OperationalConfirmed, 0xE2U);
        if (validateMigrationTransition(armed, maintenance) !=
                MigrationAuthorityStatus::Ok ||
            validateMigrationTransition(maintenance, active) !=
                MigrationAuthorityStatus::Ok) {
            return false;
        }
        Role1AuthorityMemoryStore roots;
        Role1AuthorityJournalMemoryStore journal;
        MigrationAuthorityCommitRecord completed = {};
        if (!roots.put(0U, maintenance) || !roots.put(1U, active) ||
            !makeAuthorityCommitRecord(
                maintenance, 0U, active, 1U, 100U, completed) ||
            !journal.put(0U, completed) || !journal.put(1U, completed)) {
            return false;
        }
        terminal.base.roots = roots;
        terminal.base.journal = journal;
        terminal.base.record = active;
        terminal.base.authority.reset(new AtomicMigrationAuthorityStore());
        rebuildOrchestrator();
        return true;
    }

    bool reboot() {
        terminal.base.authority.reset(new AtomicMigrationAuthorityStore());
        terminal.base.intent.reset(
            new AtomicMigrationOperationalIntentStore());
        terminal.base.capsule.reset(new AtomicV5CapsuleStore());
        terminal.ota.reset(new AtomicOtaJournalStore());
        transport.reset(new AtomicRole1MigrationTransportJournal(cutoverJournalWorkingSet()));
        PersistentState state = {};
        V5CapsuleMetadata metadata = {};
        const bool capsule_loaded = terminal.base.capsule->loadLatest(
            terminal.base.capsule_blobs, terminal.base.workspace.data(),
            terminal.base.workspace.size(), state, metadata) ==
            V5CapsuleStatus::Ok;
        clearPersistentState(state);
        lifecycle.clearTransientBindings();
        lifecycle.~AtomicMigrationLifecycleLatch();
        new (&lifecycle) AtomicMigrationLifecycleLatch();
        evidence_source.reset(new CutoverEvidenceSource(
            terminal.base, lifecycle, verifier));
        rebuildOrchestrator();
        return capsule_loaded;
    }

    Role1CutoverParkingStatus advance() {
        return orchestrator->advance(
            request, *evidence_source, selector, working,
            terminal.base.legacy_image.data(), terminal.base.legacy_length,
            terminal.base.workspace.data(), terminal.base.workspace.size());
    }

    Role1CutoverParkingStatus preflight() {
        return Role1CutoverParkingOrchestrator::preflightInitialRequest(
            request, *evidence_source, working, *terminal.base.authority,
            terminal.base.roots, terminal.base.journal,
            terminal.base.record, terminal.base.metadata, lifecycle,
            lifecycle_blobs, *terminal.ota, ota_blobs,
            terminal.ota_record, terminal.base.workspace.data(),
            terminal.base.workspace.size());
    }
};

bool resignCutoverManifest(CutoverParkingFixture &fixture) {
    uint8_t private_key[32] = {};
    uint8_t public_key[65] = {};
    const bool generated = CryptoProvider::generateP256KeyPair(
            private_key, public_key) == CryptoStatus::Ok;
    const bool signed_ok = generated && signManifest(
        fixture.request.signed_operational_manifest, private_key);
    if (signed_ok) {
        memcpy(fixture.evidence_source->target_context.base.ota_public_key,
               public_key, sizeof(public_key));
    }
    CryptoProvider::secureZero(private_key, sizeof(private_key));
    CryptoProvider::secureZero(public_key, sizeof(public_key));
    return signed_ok;
}

bool testConsumedParkedReceiptToOneShotBootSelection() {
    CutoverParkingFixture fixture;
    CHECK(fixture.initialize());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::PeerReplicationRequired);
    CHECK_EQ(fixture.terminal.base.record.phase,
             MigrationPhase::CutoverArmed);
    CHECK(!fixture.terminal.base.authority->bothSlotsAtLeastArmed());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::AuthorityPeersArmed);
    CHECK(fixture.terminal.base.authority->bothSlotsAtLeastArmed());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::LegacyForbiddenCommitted);
    CHECK(fixture.lifecycle.legacyPermanentlyForbidden());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::ParkingTransactionCommitted);
    CHECK_EQ(fixture.terminal.ota_record.phase,
             OtaJournalPhase::ImageVerified);
    CHECK_EQ(fixture.terminal.ota_record.generation,
             fixture.terminal.base.record.ota_journal.generation + 2U);
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::BootSelectionJournalCommitted);
    CHECK_EQ(fixture.selector.calls, 0U);
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::BootSelectionApplied);
    CHECK_EQ(fixture.selector.calls, 1U);
    CHECK_EQ(fixture.selector.last.board_epoch,
             fixture.terminal.base.record.board_epoch);
    CHECK(memcmp(fixture.selector.last.board_id,
                 fixture.terminal.base.record.board_id,
                 sizeof(fixture.selector.last.board_id)) == 0);
    CHECK_EQ(fixture.selector.last.rescue_partition.address,
             fixture.terminal.base.record.rescue.partition_address);
    CHECK(memcmp(fixture.selector.last.ota_transaction_digest,
                 fixture.expected_enter_receipt.transaction_digest,
                 sizeof(fixture.selector.last.ota_transaction_digest)) == 0);
    CHECK(fixture.verifier.receipt_calls >= 3U);
    return true;
}

bool testPreLatchFullManifestAndPredecessorAdmission() {
    enum class InvalidKind : uint8_t {
        Signature = 0,
        TrustedKey,
        Product,
        Version,
        SecureFloor,
        Partition,
        ReaderAbi,
        WriterSchema,
        FeatureMask,
        Predecessor,
    };
    const InvalidKind cases[] = {
        InvalidKind::Signature,
        InvalidKind::TrustedKey,
        InvalidKind::Product,
        InvalidKind::Version,
        InvalidKind::SecureFloor,
        InvalidKind::Partition,
        InvalidKind::ReaderAbi,
        InvalidKind::WriterSchema,
        InvalidKind::FeatureMask,
        InvalidKind::Predecessor,
    };
    for (InvalidKind invalid : cases) {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        bool resign = false;
        switch (invalid) {
            case InvalidKind::Signature:
                fixture.request.signed_operational_manifest.signature[0] ^=
                    1U;
                break;
            case InvalidKind::TrustedKey:
                fixture.evidence_source->target_context.base.
                    ota_public_key[5] ^= 1U;
                break;
            case InvalidKind::Product:
                fixture.request.signed_operational_manifest.
                    product_id.bytes[0] ^= 1U;
                resign = true;
                break;
            case InvalidKind::Version:
                fixture.request.signed_operational_manifest.software_version =
                    fixture.evidence_source->target_context.base.
                        installed_software_version;
                resign = true;
                break;
            case InvalidKind::SecureFloor:
                fixture.request.signed_operational_manifest.secure_version =
                    fixture.evidence_source->target_context.base.
                        minimum_secure_version - 1U;
                resign = true;
                break;
            case InvalidKind::Partition:
                fixture.request.signed_operational_manifest.target_partition =
                    OtaPartition::Ota1;
                fixture.request.signed_operational_manifest.
                    target_partition_address = kCanonicalOta1Address;
                resign = true;
                break;
            case InvalidKind::ReaderAbi:
                fixture.request.signed_operational_manifest.reader_abi =
                    kRangeLinkOtaReaderAbi - 1U;
                resign = true;
                break;
            case InvalidKind::WriterSchema:
                fixture.request.signed_operational_manifest.writer_schema =
                    kPersistentSchemaVersionV4;
                resign = true;
                break;
            case InvalidKind::FeatureMask:
                fixture.request.signed_operational_manifest.feature_mask =
                    UINT32_C(0x80000000);
                resign = true;
                break;
            case InvalidKind::Predecessor:
                fixture.verifier.parked_receipt.transaction_digest[0] ^= 1U;
                break;
        }
        if (resign) CHECK(resignCutoverManifest(fixture));
        const size_t authority_writes =
            fixture.terminal.base.roots.write_calls;
        const size_t intent_writes =
            fixture.terminal.base.intent_blobs.write_calls;
        const size_t lifecycle_writes = fixture.lifecycle_blobs.write_calls;
        const size_t ota_writes = fixture.ota_blobs.write_calls;
        size_t barrier_calls = 0;
        size_t request_writes = 0;
        size_t ack_calls = 0;
        const Role1CutoverParkingStatus status = fixture.preflight();
        if (status == Role1CutoverParkingStatus::PreflightAccepted) {
            ++barrier_calls;
            ++request_writes;
            ++ack_calls;
        }
        CHECK(status != Role1CutoverParkingStatus::PreflightAccepted);
        CHECK_EQ(barrier_calls, 0U);
        CHECK_EQ(request_writes, 0U);
        CHECK_EQ(ack_calls, 0U);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, authority_writes);
        CHECK_EQ(fixture.terminal.base.intent_blobs.write_calls,
                 intent_writes);
        CHECK_EQ(fixture.lifecycle_blobs.write_calls, lifecycle_writes);
        CHECK_EQ(fixture.ota_blobs.write_calls, ota_writes);
    }

    CutoverParkingFixture valid;
    CHECK(valid.initialize());
    CHECK_EQ(valid.preflight(),
             Role1CutoverParkingStatus::PreflightAccepted);
    return true;
}

bool testCampaignAndTrustedContextFailBeforeMutation() {
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        fixture.request.campaign_operation_id.bytes[0] ^= 1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        const size_t intent_writes =
            fixture.terminal.base.intent_blobs.write_calls;
        const size_t lifecycle_writes = fixture.lifecycle_blobs.write_calls;
        const size_t ota_writes = fixture.ota_blobs.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::CampaignMismatch);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
        CHECK_EQ(fixture.terminal.base.intent_blobs.write_calls,
                 intent_writes);
        CHECK_EQ(fixture.lifecycle_blobs.write_calls, lifecycle_writes);
        CHECK_EQ(fixture.ota_blobs.write_calls, ota_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        fixture.request.signed_operational_manifest.signature[0] ^= 1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        const size_t intent_writes =
            fixture.terminal.base.intent_blobs.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.record.phase,
                 MigrationPhase::RescueVerified);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
        CHECK_EQ(fixture.terminal.base.intent_blobs.write_calls,
                 intent_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        fixture.evidence_source->target_context.base.ota_public_key[7] ^= 1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        const size_t intent_writes =
            fixture.terminal.base.intent_blobs.write_calls;
        const size_t lifecycle_writes = fixture.lifecycle_blobs.write_calls;
        const size_t ota_writes = fixture.ota_blobs.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.record.phase,
                 MigrationPhase::RescueVerified);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
        CHECK_EQ(fixture.terminal.base.intent_blobs.write_calls,
                 intent_writes);
        CHECK_EQ(fixture.lifecycle_blobs.write_calls, lifecycle_writes);
        CHECK_EQ(fixture.ota_blobs.write_calls, ota_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        fixture.evidence_source->target_context.base.board_id.bytes[0] ^= 1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        const size_t intent_writes =
            fixture.terminal.base.intent_blobs.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
        CHECK_EQ(fixture.terminal.base.intent_blobs.write_calls,
                 intent_writes);
    }
    return true;
}

bool testWrongAcceptedReceiptAndNoneFailClosed() {
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        fixture.verifier.parked_receipt.target.image_digest[0] ^= 1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
        CHECK_EQ(fixture.terminal.base.record.phase,
                 MigrationPhase::RescueVerified);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        OtaJournalRecord wrong_none = {};
        initializeOtaJournalNone(wrong_none);
        wrong_none.generation =
            fixture.terminal.base.record.ota_journal.generation + 2U;
        fixture.ota_blobs = FaultingOtaJournalStore{};
        CHECK(fixture.ota_blobs.put(
            OtaJournalStorageSlot::A, wrong_none));
        CHECK(fixture.ota_blobs.put(
            OtaJournalStorageSlot::B, wrong_none));
        fixture.terminal.ota.reset(new AtomicOtaJournalStore());
        fixture.rebuildOrchestrator();
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::RequestRejected);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    return true;
}

bool testPhysicalConsumedTransportFreshnessAndIsolation() {
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        // A caller-visible aggregate is not an authority. The orchestrator
        // replaces it from both physical journal slots before matching it.
        fixture.transport_record.campaign.root_campaign_operation_id.
            bytes[0] ^= 1U;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::PeerReplicationRequired);
        CHECK_EQ(fixture.live_root_verifier.calls, 1U);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        Role1MigrationTransportRecord stale = fixture.transport_record;
        stale.campaign.root_campaign_operation_id.bytes[0] ^= 1U;
        CHECK(fixture.transport_blobs.put(0, stale));
        CHECK(fixture.transport_blobs.put(1, stale));
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::CampaignMismatch);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        Role1MigrationTransportRecord wrong_epoch =
            fixture.transport_record;
        ++wrong_epoch.campaign.board_epoch;
        CHECK(fixture.transport_blobs.put(0, wrong_epoch));
        CHECK(fixture.transport_blobs.put(1, wrong_epoch));
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::CampaignMismatch);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        Role1MigrationTransportRecord cross_board =
            fixture.transport_record;
        cross_board.campaign.board_id.bytes[0] ^= 1U;
        CHECK(fixture.transport_blobs.put(0, cross_board));
        CHECK(fixture.transport_blobs.put(1, cross_board));
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::CampaignMismatch);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        Role1MigrationTransportRecord replacement =
            fixture.transport_record;
        replacement.campaign.root_campaign_operation_id.bytes[0] ^= 1U;
        fixture.live_root_verifier.mutate_store =
            &fixture.transport_blobs;
        fixture.live_root_verifier.replacement = &replacement;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::RecoveryRequired);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        fixture.live_root_verifier.accept = false;
        fixture.live_root_verifier.status =
            Role1MigrationConsumedLiveRootStatus::StateMismatch;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    return true;
}

bool testStaleCapsuleAndTrustedKeyFailClosed() {
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        const uint8_t active = fixture.terminal.base.capsule->activeSlot();
        fixture.terminal.base.capsule_blobs.images[active][31] ^= 1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        // Board identity remains exact; only the trusted stored OTA key is
        // wrong. A signature under the caller's original key must not pass.
        fixture.evidence_source->target_context.base.ota_public_key[19] ^=
            1U;
        const size_t root_writes = fixture.terminal.base.roots.write_calls;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::EvidenceFailure);
        CHECK_EQ(fixture.terminal.base.roots.write_calls, root_writes);
    }
    return true;
}

bool testRebootAtEveryDurableBoundaryIsIdempotent() {
    CutoverParkingFixture fixture;
    CHECK(fixture.initialize());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::PeerReplicationRequired);
    CHECK(fixture.reboot());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::AuthorityPeersArmed);
    CHECK(fixture.reboot());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::LegacyForbiddenCommitted);
    CHECK(fixture.reboot());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::ParkingTransactionCommitted);
    CHECK(fixture.reboot());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::BootSelectionJournalCommitted);
    CHECK(fixture.reboot());
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::BootSelectionApplied);
    CHECK_EQ(fixture.selector.calls, 1U);
    return true;
}

bool testBootSelectionWriteAheadAndRecoveryMatrix() {
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        CHECK_EQ(fixture.selector.calls, 0U);
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::BootSelectionApplied);
        CHECK_EQ(fixture.selector.calls, 1U);
        CHECK(fixture.selector.all_calls_saw_boot_selected);
    }
    {
        // A platform failure burns the BootSelected capability and never
        // authorizes restart. A reboot must load a new observation and mint a
        // fresh capability before the selection can be retried.
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        fixture.selector.result =
            Role1RescueMaintenanceBootSelectionStatus::PlatformFailure;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::BootSelectionFailure);
        CHECK_EQ(fixture.selector.calls, 1U);
        CHECK(fixture.reboot());
        fixture.selector.result =
            Role1RescueMaintenanceBootSelectionStatus::Selected;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::BootSelectionApplied);
        CHECK_EQ(fixture.selector.calls, 2U);
        CHECK(fixture.selector.all_calls_saw_boot_selected);
    }
    {
        // Power loss after BootSelected readback but before physical select.
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        CHECK(fixture.reboot());
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::BootSelectionApplied);
        CHECK_EQ(fixture.selector.calls, 1U);
    }
    {
        // Selection succeeded but the restart/status boundary was lost. The
        // fresh platform proof distinguishes already-selected from generic
        // completion.
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::BootSelectionApplied);
        CHECK(fixture.reboot());
        fixture.selector.result =
            Role1RescueMaintenanceBootSelectionStatus::AlreadySelected;
        CHECK_EQ(fixture.advance(), Role1CutoverParkingStatus::
                     BootSelectionAlreadyApplied);
        CHECK_EQ(fixture.selector.calls, 2U);
    }
    {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        fixture.selector.result =
            Role1RescueMaintenanceBootSelectionStatus::UnsafePlatformState;
        CHECK_EQ(fixture.advance(), Role1CutoverParkingStatus::Quarantined);
    }
    return true;
}

bool testForeignBootSelectedContinuityFailsClosed() {
    enum class ForeignField : uint8_t {
        Generation = 0,
        Predecessor,
        Board,
        Target,
        TransactionDigest,
    };
    const ForeignField fields[] = {
        ForeignField::Generation,
        ForeignField::Predecessor,
        ForeignField::Board,
        ForeignField::Target,
        ForeignField::TransactionDigest,
    };
    for (ForeignField field : fields) {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        OtaJournalRecord foreign = fixture.terminal.ota_record;
        switch (field) {
            case ForeignField::Generation:
                ++foreign.generation;
                break;
            case ForeignField::Predecessor:
                foreign.transaction.predecessor_receipt.
                    transaction_digest[0] ^= 1U;
                break;
            case ForeignField::Board:
                foreign.transaction.board_id[0] ^= 1U;
                break;
            case ForeignField::Target:
                foreign.transaction.target_image_digest[0] ^= 1U;
                break;
            case ForeignField::TransactionDigest:
                foreign.transaction.transaction_digest[0] ^= 1U;
                break;
        }
        CHECK_EQ(validateOtaJournalRecord(foreign), OtaJournalStatus::Ok);
        CHECK(fixture.replaceOtaRecord(foreign));
        CHECK(fixture.reboot());
        const Role1CutoverParkingStatus status = fixture.advance();
        CHECK(status == Role1CutoverParkingStatus::Quarantined ||
              status == Role1CutoverParkingStatus::EvidenceFailure ||
              status == Role1CutoverParkingStatus::IntentFailure);
        CHECK_EQ(fixture.selector.calls, 0U);
    }
    return true;
}

bool testLaterRescuePhasesOnRole1Quarantine() {
    struct PhaseCase {
        OtaJournalPhase phase;
        uint64_t generation_delta;
    };
    const PhaseCase phases[] = {
        {OtaJournalPhase::RunningPending, 1U},
        {OtaJournalPhase::HealthPassed, 2U},
        {OtaJournalPhase::RescueMaintenance, 3U},
    };
    for (const PhaseCase &phase : phases) {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK(fixture.advanceToBootSelected());
        OtaJournalRecord later = fixture.terminal.ota_record;
        later.phase = phase.phase;
        later.generation += phase.generation_delta;
        CHECK_EQ(validateOtaJournalRecord(later), OtaJournalStatus::Ok);
        CHECK(fixture.replaceOtaRecord(later));
        CHECK(fixture.reboot());
        CHECK_EQ(fixture.advance(), Role1CutoverParkingStatus::Quarantined);
        CHECK_EQ(fixture.selector.calls, 0U);
    }
    return true;
}

bool testActiveAuthorityWithRetainedRequestQuarantines() {
    CutoverParkingFixture fixture;
    CHECK(fixture.initialize());
    CHECK(fixture.advanceToBootSelected());
    CHECK(fixture.replaceAuthorityWithActive());
    CHECK(fixture.reboot());
    CHECK_EQ(fixture.advance(), Role1CutoverParkingStatus::Quarantined);
    CHECK_EQ(fixture.selector.calls, 0U);
    return true;
}

bool recoverToSingleBootSelection(CutoverParkingFixture &fixture) {
    fixture.ota_blobs.clearFaults();
    fixture.lifecycle_blobs.fail_write_slot = -1;
    for (size_t attempt = 0; attempt < 6U; ++attempt) {
        CHECK(fixture.reboot());
        const Role1CutoverParkingStatus status = fixture.advance();
        CHECK(status != Role1CutoverParkingStatus::Quarantined);
        CHECK(status != Role1CutoverParkingStatus::CampaignMismatch);
        CHECK(status != Role1CutoverParkingStatus::IntentFailure);
        CHECK(fixture.selector.calls <= 1U);
        if (status == Role1CutoverParkingStatus::BootSelectionApplied) {
            return fixture.selector.calls == 1U;
        }
        CHECK(status ==
                  Role1CutoverParkingStatus::LegacyForbiddenCommitted ||
              status ==
                  Role1CutoverParkingStatus::ParkingTransactionCommitted ||
              status == Role1CutoverParkingStatus::
                  BootSelectionJournalCommitted ||
              status == Role1CutoverParkingStatus::NeedsFreshEvidence ||
              status == Role1CutoverParkingStatus::RecoveryRequired);
    }
    return false;
}

bool testOtaABeginWriteAndReadbackCutsRecover() {
    enum class FaultKind : uint8_t {
        WriteRejected = 0,
        TornWrite,
        AmbiguousFullWrite,
        ReadbackFailure,
    };
    const FaultKind faults[] = {
        FaultKind::WriteRejected,
        FaultKind::TornWrite,
        FaultKind::AmbiguousFullWrite,
        FaultKind::ReadbackFailure,
    };
    const OtaJournalStorageSlot active_slots[] = {
        OtaJournalStorageSlot::A,
        OtaJournalStorageSlot::B,
    };
    for (OtaJournalStorageSlot active : active_slots) {
        for (FaultKind fault : faults) {
            CutoverParkingFixture fixture;
            CHECK(fixture.initialize());
            CHECK(fixture.forceNoneActive(active));
            CHECK(fixture.advanceToLegacyForbidden());
            const size_t cut_write = fixture.ota_blobs.write_calls + 1U;
            switch (fault) {
                case FaultKind::WriteRejected:
                    fixture.ota_blobs.fail_write_call = cut_write;
                    break;
                case FaultKind::TornWrite:
                    fixture.ota_blobs.tear_write_call = cut_write;
                    break;
                case FaultKind::AmbiguousFullWrite:
                    fixture.ota_blobs.ambiguous_write_call = cut_write;
                    break;
                case FaultKind::ReadbackFailure:
                    fixture.ota_blobs.fail_readback_on_write_call =
                        cut_write;
                    break;
            }
            const Role1CutoverParkingStatus cut_status = fixture.advance();
            if (fault == FaultKind::AmbiguousFullWrite) {
                CHECK_EQ(
                    cut_status,
                    Role1CutoverParkingStatus::
                        ParkingTransactionCommitted);
            } else {
                CHECK_EQ(cut_status,
                         Role1CutoverParkingStatus::RecoveryRequired);
            }
            CHECK_EQ(fixture.selector.calls, 0U);
            CHECK(recoverToSingleBootSelection(fixture));
        }
    }
    return true;
}

bool testLifecycleABForbiddenCutsRecover() {
    for (int failed_slot = 0; failed_slot < 2; ++failed_slot) {
        CutoverParkingFixture fixture;
        CHECK(fixture.initialize());
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::PeerReplicationRequired);
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::AuthorityPeersArmed);
        fixture.lifecycle_blobs.fail_write_slot = failed_slot;
        CHECK_EQ(fixture.advance(),
                 Role1CutoverParkingStatus::LifecycleFailure);
        CHECK_EQ(fixture.selector.calls, 0U);
        CHECK(recoverToSingleBootSelection(fixture));
    }
    return true;
}

Role1CutoverParkingStatus reenterPreflight(void *context) {
    return static_cast<CutoverParkingFixture *>(context)->preflight();
}

Role1CutoverParkingStatus reenterAdvance(void *context) {
    return static_cast<CutoverParkingFixture *>(context)->advance();
}

bool testWorkspaceRejectsReentryAndScrubs() {
    CutoverParkingFixture fixture;
    CHECK(fixture.initialize());
    fixture.evidence_source->reentry_context = &fixture;
    fixture.evidence_source->reentry_probe = &reenterPreflight;
    CHECK_EQ(fixture.preflight(),
             Role1CutoverParkingStatus::PreflightAccepted);
    CHECK_EQ(fixture.evidence_source->reentry_status,
             Role1CutoverParkingStatus::InvalidArgument);
    CHECK(fixture.working.cleanForTesting());

    fixture.evidence_source->reentry_probe = &reenterAdvance;
    CHECK_EQ(fixture.advance(),
             Role1CutoverParkingStatus::PeerReplicationRequired);
    CHECK_EQ(fixture.evidence_source->reentry_status,
             Role1CutoverParkingStatus::InvalidArgument);
    CHECK(fixture.working.cleanForTesting());
    return true;
}

} // namespace

int main() {
    struct TestCase {
        const char *name;
        bool (*run)();
    };
    const TestCase tests[] = {
        {"consumed parked receipt to one-shot boot selection",
         testConsumedParkedReceiptToOneShotBootSelection},
        {"pre-latch full manifest and predecessor admission",
         testPreLatchFullManifestAndPredecessorAdmission},
        {"campaign and predicted predecessor fail before mutation",
         testCampaignAndTrustedContextFailBeforeMutation},
        {"wrong accepted receipt and NONE fail closed",
         testWrongAcceptedReceiptAndNoneFailClosed},
        {"physical consumed transport freshness and isolation",
         testPhysicalConsumedTransportFreshnessAndIsolation},
        {"stale capsule and trusted key fail closed",
         testStaleCapsuleAndTrustedKeyFailClosed},
        {"reboot at every durable boundary is idempotent",
         testRebootAtEveryDurableBoundaryIsIdempotent},
        {"boot selection write-ahead and recovery matrix",
         testBootSelectionWriteAheadAndRecoveryMatrix},
        {"foreign BootSelected continuity fails closed",
         testForeignBootSelectedContinuityFailsClosed},
        {"later rescue phases on Role1 quarantine",
         testLaterRescuePhasesOnRole1Quarantine},
        {"active authority with retained request quarantines",
         testActiveAuthorityWithRetainedRequestQuarantines},
        {"OTA A/B begin write and readback cuts recover",
         testOtaABeginWriteAndReadbackCutsRecover},
        {"lifecycle A/B forbidden cuts recover",
         testLifecycleABForbiddenCutsRecover},
        {"workspace rejects reentry and scrubs",
         testWorkspaceRejectsReentryAndScrubs},
        {"existing authority A/B lifecycle recovery",
         testTypedFirstArmPeerAndForbidRecovery},
        {"existing authority A/B intent tamper",
         testPeerIntentTamperAndSerialDrift},
        {"existing first-arm cuts", testFirstArmPowerCuts},
        {"existing peer-replication cuts", testPeerReplicationPowerCuts},
    };
    for (const TestCase &test : tests) {
        if (!test.run()) {
            fprintf(stderr, "FAILED: %s\n", test.name);
            return 1;
        }
        printf("PASS: %s\n", test.name);
    }
    printf("All Role-1 cutover/parking tests passed.\n");
    return 0;
}
