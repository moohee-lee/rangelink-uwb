#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_authority.h"

namespace rangelink {
namespace production {

// Schema 2 is a one-way board/source-lineage latch. Empty media is never a
// Pristine attestation: only an authority-consumed compatibility action may
// create the replicated Pristine record. After LegacyPermitted, its sole
// source advance is the tagged, exact generation+1 Role-1 replay-floor
// catch-up authorized by the already durable RescueVerified successor.
constexpr uint16_t kMigrationLifecycleSchemaVersion = 2;
constexpr size_t kMigrationLifecycleRecordBytes = 192;
// Schema-2 originally required bytes [140,188) to be zero.  The Role-1
// replay-floor catch-up consumes [140,184) as an explicit typed-lineage
// extension.  That choice is deliberate: a pre-catch-up reader rejects the
// new image as invalid instead of booting an old source (fail-closed firmware
// rollback), while current readers still accept the all-zero legacy form.
constexpr size_t kMigrationLifecycleRole1CatchUpMarkerOffset = 140;
constexpr size_t kMigrationLifecycleRole1CatchUpExtensionEnd = 184;

enum class MigrationLifecycleStatus : uint8_t {
    Ok = 0,
    Empty,
    Degraded,
    InvalidArgument,
    InvalidEncoding,
    IoFailure,
    ReadbackFailure,
    DivergentSlots,
    ForbiddenRepairRequired,
    NotLoaded,
    Quarantined,
    PristineRepairRequired,
    LifecycleMismatch,
    GenerationExhausted,
};

class MigrationLifecycleBlobStore {
public:
    virtual ~MigrationLifecycleBlobStore() {}
    virtual bool readLifecycleSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeLifecycleSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

class AtomicMigrationLifecycleLatch final : public MigrationLifecycleVerifier {
public:
    AtomicMigrationLifecycleLatch();
    ~AtomicMigrationLifecycleLatch();
    AtomicMigrationLifecycleLatch(
        const AtomicMigrationLifecycleLatch &) = delete;
    AtomicMigrationLifecycleLatch &operator=(
        const AtomicMigrationLifecycleLatch &) = delete;
    AtomicMigrationLifecycleLatch(
        AtomicMigrationLifecycleLatch &&) = delete;
    AtomicMigrationLifecycleLatch &operator=(
        AtomicMigrationLifecycleLatch &&) = delete;

    MigrationLifecycleStatus load(
        MigrationLifecycleBlobStore &store,
        const uint8_t expected_board_id[16]
    );
    // Repairs only from an already exact selected record. It can never mint
    // Pristine/Permitted/Forbidden from Empty or two corrupt slots.
    MigrationLifecycleStatus repairRedundancy(
        MigrationLifecycleBlobStore &store
    );

    // Every attestation is bound to a fresh exact A/B authority+COMPLETED-
    // journal readback. The workspace belongs to the current synchronous
    // maintenance frame and must be detached before any service starts.
    bool bindAuthorityStorage(
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    void bindLegacyMutationObservation(
        MigrationLegacyMutationAction action,
        uint64_t boot_session_nonce,
        uint64_t observation_sequence,
        const MigrationLegacyJournalIdentity &journal_identity
    );
    void clearTransientBindings();

    MigrationLifecycleStatus permanentlyForbidLegacy(
        MigrationLifecycleBlobStore &store,
        AtomicMigrationAuthorityStore &authority,
        MigrationLifecycleForbidPermit &permit
    );

    bool attestMigrationLifecycle(
        const MigrationLifecycleRootIdentity &expected,
        MigrationLifecycleState &state
    ) override;
    bool attestRescueVerifiedReplayFloorCatchUp(
        const MigrationLifecycleRootIdentity &expected_current,
        const V5LegacySourceIdentity &frozen_source,
        const V5LegacySourceIdentity &merged_source,
        MigrationLifecycleState &state
    ) override;
    bool recoverOrCommitRescueVerifiedReplayFloorCatchUp(
        Role1ReplayFloorLifecycleCatchUpPermit &permit,
        MigrationLifecycleState &state
    ) override;
    bool attestPristineCompatibilityLifecycle(
        const uint8_t expected_board_id[16]
    ) override;
    bool attestLegacyMutationAdmission(
        const MigrationLifecycleRootIdentity &expected_root,
        MigrationLegacyMutationAction expected_action,
        uint64_t expected_boot_session_nonce,
        uint64_t expected_observation_sequence,
        const MigrationLegacyJournalIdentity &expected_journal
    ) override;

    bool loaded() const;
    MigrationLifecycleState state() const;
    bool legacyPermanentlyForbidden() const;
    bool degraded() const;
    bool quarantined() const;

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    MigrationLifecycleStatus stagePristineForTesting(
        MigrationLifecycleBlobStore &store,
        const LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeAction action
    );
    MigrationLifecycleStatus completeBootstrapForTesting(
        MigrationLifecycleBlobStore &store,
        const MigrationBootstrapIdentity &bootstrap,
        const MigrationLifecycleRootIdentity &root
    );
    // Storage cut/recovery tests use an already sealed authority root. This
    // bypass is absent from firmware; production must consume the one-shot
    // MigrationLifecycleForbidPermit above.
    MigrationLifecycleStatus permanentlyForbidForTesting(
        MigrationLifecycleBlobStore &store,
        const MigrationLifecycleRootIdentity &root
    );
#endif

private:
    // The fresh authority verifier owns a disjoint frame from the lifecycle
    // frame.  authorityRootFreshExact() nests authority.load(), so sharing one
    // union would alias live lifecycle evidence.
    AtomicMigrationAuthorityStore fresh_authority_store_;
    static constexpr size_t kPrivateWorkingFrameBytes = 1280;
    alignas(max_align_t) uint8_t
        private_working_frame_[kPrivateWorkingFrameBytes];
    bool private_working_frame_in_use_;

    MigrationLifecycleStatus stagePristineCompatibilityBootstrap(
        MigrationLifecycleBlobStore &store,
        const LegacyOtaBridgeIdentity &identity,
        LegacyOtaBridgeAction action
    );
    MigrationLifecycleStatus completeCompatibilityBootstrap(
        MigrationLifecycleBlobStore &store,
        const MigrationBootstrapIdentity &bootstrap,
        const MigrationLifecycleRootIdentity &root
    );
    MigrationLifecycleStatus persistCurrent(
        MigrationLifecycleBlobStore &store,
        bool write_both
    );
    bool authorityRootFreshExact(
        const MigrationLifecycleRootIdentity &expected
    );

    bool loaded_;
    bool degraded_;
    bool quarantined_;
    bool first_write_torn_;
    uint8_t active_slot_;
    uint8_t repair_slot_;
    uint64_t generation_;
    MigrationLifecycleState state_;
    uint8_t board_id_[16];
    uint64_t board_epoch_;
    V5LegacySourceIdentity source_;
    MigrationSecureFloorIdentity secure_floor_;
    uint8_t bridge_receipt_digest_[kV5DigestBytes];
    bool role1_replay_floor_catchup_applied_;
    uint64_t role1_previous_source_generation_;
    uint8_t role1_previous_source_digest_[kV5DigestBytes];

    MigrationLifecycleBlobStore *lifecycle_blobs_;
    MigrationAuthorityBlobStore *authority_blobs_;
    MigrationAuthorityCommitJournal *authority_journal_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    bool legacy_observation_bound_;
    MigrationLegacyMutationAction legacy_action_;
    uint64_t legacy_boot_nonce_;
    uint64_t legacy_observation_sequence_;
    MigrationLegacyJournalIdentity legacy_journal_;

    friend class EspLegacyOtaBridgePlatform;
};

#if defined(RANGELINK_FACTORY_PROVISIONING_TOOL)
// Offline factory tooling is the only caller allowed to mint the initial
// replicated LegacyPermitted lifecycle image. Shipped firmware does not
// compile this entry point. The supplied root must be the exact encoded
// generation-1 factory Legacy authority, and the release binding is the
// nonzero SHA-256 of the approved per-board factory/release inputs.
bool encodeFactoryProvisionedLegacyPermittedLifecycle(
    const MigrationLifecycleRootIdentity &root,
    const uint8_t factory_release_binding_sha256[kV5DigestBytes],
    uint8_t *output,
    size_t capacity,
    size_t &output_length
);
#endif

} // namespace production
} // namespace rangelink
