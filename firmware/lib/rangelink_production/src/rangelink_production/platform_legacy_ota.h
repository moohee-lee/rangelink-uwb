#pragma once

#if defined(ARDUINO_ARCH_ESP32)

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/legacy_ota_bridge.h"
#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/persistent_state.h"

namespace rangelink {
namespace production {

// ESP-IDF owner for the one-time journal-less v4 compatibility bridge. It is
// deliberately separate from the generic OTA coordinator: only the opaque
// bridge evidence can mark/confirm/rollback an unjournaled image.
class EspLegacyOtaBridgePlatform final :
    public LegacyOtaBridgePlatformOps,
    public MigrationBootstrapCoordinator {
public:
    EspLegacyOtaBridgePlatform();

    bool begin(
        PersistentState &state,
        AtomicPersistentStore &state_store,
        StateBlobStore &state_blobs,
        LegacyOtaBridgeStageBlobStore &bridge_blobs,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        AtomicPersistentStore::ScratchLease &scratch_lease
    );
    bool beginBootSession(uint64_t nonzero_boot_session_nonce);
    void endScratchSession();
    LegacyOtaBridgeStoreStatus loadDurableStage(
        LegacyOtaBridgeDurableStageObservation &observation
    );
    LegacyOtaBridgeStoreStatus repairDurableStage();
    void bindFreshObservation(
        uint64_t observation_sequence,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation
    );
    // First-write-torn recovery is deliberately not part of the generic
    // bridge platform interface. It can run only after a fresh post-reboot
    // action proof is combined with an Empty-authority pristine permit; the
    // authority callback performs the private store repair in the same frame.
    bool recoverTornFirstWrite(
        uint64_t observation_sequence,
        const OtaJournalRecord &journal,
        const OtaBootObservation &observation,
        const VerifiedLegacyOtaBridgeEvidence &evidence,
        const LegacyOtaBridgeDurableStageObservation &durable_stage
    );

    bool stageCompatibilityBootstrap(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override;
    bool markLegacyRunningImageValid(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override;
    bool commitLegacyConfirmedProtectedState(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override;
    bool finalizeCompatibilityBootstrap(
        const LegacyOtaBridgeIdentity &identity
    ) override;
    bool stageLegacyRollback(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override;
    bool rollbackLegacyRunningImageAndReboot(
        const VerifiedLegacyOtaBridgeEvidence &evidence
    ) override;
    bool clearRolledBackLegacyPendingState(
        const LegacyOtaBridgeIdentity &identity
    ) override;
    bool finalizeRolledBackBootstrap(
        const LegacyOtaBridgeIdentity &identity
    ) override;

    bool consumePristineCompatibilityMutationAdmission(
        const LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeAction action,
        MigrationPristineMutationPurpose purpose,
        LegacyOtaBridgeDurableStageStatus first_write_status,
        uint8_t torn_slot,
        uint64_t store_observation_serial,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        uint64_t bridge_action_issuer_serial,
        uint64_t authority_observation_serial,
        const MigrationLifecycleRootIdentity *existing_root
    ) override;
    bool stagePristineCompatibilityBootstrap(
        const MigrationBootstrapIdentity &expected
    ) override;
    bool completeCompatibilityBootstrap(
        const MigrationBootstrapIdentity &expected,
        const MigrationLifecycleRootIdentity &root
    ) override;
    bool consumeCompletedCompatibilityBootstrap(
        const MigrationBootstrapIdentity &expected,
        const MigrationLifecycleRootIdentity &root
    ) override;

private:
    bool actionAuthorized(
        LegacyOtaBridgeAction expected,
        const VerifiedLegacyOtaBridgeEvidence *evidence
    ) const;
    bool currentPlatformIdentityMatches(
        const OtaPartitionIdentity &expected,
        uint32_t expected_secure_floor
    ) const;
    bool loadAuthorityForPristineAction();
    bool authorizePristineAction(
        LegacyOtaBridgeAction expected,
        const VerifiedLegacyOtaBridgeEvidence *evidence,
        MigrationPristineMutationPurpose purpose,
        MigrationPristineCompatibilityBootstrapPermit &permit
    );
    void clearPristineCallbackContext();

    PersistentState *state_;
    AtomicPersistentStore *state_store_;
    StateBlobStore *state_blobs_;
    LegacyOtaBridgeStageBlobStore *bridge_blobs_;
    MigrationAuthorityBlobStore *authority_blobs_;
    MigrationAuthorityCommitJournal *authority_journal_;
    MigrationLifecycleBlobStore *lifecycle_blobs_;
    AtomicPersistentStore::ScratchLease *scratch_lease_;
    const OtaJournalRecord *fresh_journal_;
    const OtaBootObservation *fresh_observation_;
    uint64_t boot_session_nonce_;
    uint64_t fresh_observation_sequence_;
    AtomicLegacyOtaBridgeStageStore bridge_store_;
    LegacyOtaBridgeActionIssuer action_issuer_;
    AtomicMigrationAuthorityStore authority_store_;
    AtomicMigrationLifecycleLatch lifecycle_;
    MigrationAuthorityRecord authority_record_;
    MigrationAuthorityMetadata authority_metadata_;
    const VerifiedLegacyOtaBridgeEvidence *callback_evidence_;
    LegacyOtaBridgeAction callback_action_;
    MigrationPristineMutationPurpose callback_purpose_;
    MigrationBootstrapIdentity callback_bootstrap_;
    MigrationAuthorityRecord callback_authority_;
    bool callback_context_active_;
    bool callback_bootstrap_active_;
    // Process-lifetime INTERNAL owner storage. Finalization constructs its
    // large bootstrap/root/permit tuple here before any durable authority
    // mutation; concurrent/reentrant entry fails closed and every exit scrubs
    // the complete bank.
    alignas(max_align_t) uint8_t private_working_storage_[2048];
    alignas(uint32_t) uint32_t private_working_in_use_;
    // Authorization is nested by both torn-write recovery and finalization,
    // so it must not alias the outer finalization bank above.  This second
    // process-lifetime INTERNAL bank replaces the verified-action/decision
    // automatic tuple on the setup stack and is scrubbed on every exit.
    // The current Xtensa ABI frame is 472 bytes. Keep a small, compile-time
    // checked margin without carrying a second multi-kilobyte bank inside
    // every boot guard.
    alignas(max_align_t) uint8_t private_authorize_storage_[512];
    alignas(uint32_t) uint32_t private_authorize_in_use_;
    bool ready_;
};

} // namespace production
} // namespace rangelink

#endif
