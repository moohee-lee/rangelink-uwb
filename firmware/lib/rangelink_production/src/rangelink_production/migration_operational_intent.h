#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_authority.h"
#include "rangelink_production/ota_transaction_contract.h"

namespace rangelink {
namespace production {

class TrustedRole1MigrationPlanCoordinator;
class Role1CutoverParkingOrchestrator;

constexpr uint16_t kMigrationOperationalIntentSchemaVersion = 2;
constexpr size_t kMigrationOperationalIntentEncodedBytes = 384;
// stageVerifiedPlan owns and zeroizes this fixed prefix of caller scratch.
// Extra capacity is outside the contract and is neither used nor modified.
constexpr size_t kMigrationOperationalIntentWorkspaceBytes =
    kV5CapsuleMaximumBytes;

enum class MigrationOperationalIntentStatus : uint8_t {
    Ok = 0,
    Empty,
    InvalidArgument,
    NotLoaded,
    LengthMismatch,
    BadMagic,
    UnsupportedSchema,
    InvalidField,
    DigestMismatch,
    CrcMismatch,
    IoFailure,
    ResourceLimit,
    HashFailure,
    ReadbackFailure,
    DivergentSlots,
    GenerationGap,
    GenerationExhausted,
    AuthorityMismatch,
    Quarantined,
};

class MigrationOperationalIntentBlobStore {
public:
    virtual ~MigrationOperationalIntentBlobStore() {}
    virtual bool readOperationalIntentSlot(
        uint8_t slot,
        uint8_t *output,
        size_t capacity,
        size_t &length
    ) = 0;
    virtual bool writeOperationalIntentSlot(
        uint8_t slot,
        const uint8_t *input,
        size_t length
    ) = 0;
};

struct MigrationOperationalIntentRecord {
    uint64_t generation;
    uint8_t board_id[16];
    uint64_t board_epoch;
    // Audit identity of the first RescueVerified -> CutoverArmed root. Later
    // same-phase receipt successors advance the live authority generation but
    // must retain the exact release-plan projection below.
    uint64_t first_arm_authority_generation;
    uint8_t release_plan_sha256[kV5DigestBytes];
    uint64_t maintenance_intent_generation;
    uint8_t maintenance_intent_digest[kV5DigestBytes];
    MigrationOperationalTargetIdentity target;
    // Hash of the exact P-256 public key that authorized target's manifest.
    // This prevents a correctly signed manifest from a different release-key
    // lineage from being substituted after the role-1 plan is staged.
    uint8_t ota_public_key_sha256[kV5DigestBytes];
};

// Opaque, one-observation proof that both fixed state5 slots contain the same
// exact operational target and that it is bidirectionally bound to the loaded
// CUTOVER_ARMED authority root.  A raw target structure is data, never an
// authorization to arm role-2 networking.
class MigrationOperationalIntentEvidence final {
public:
    MigrationOperationalIntentEvidence();
    ~MigrationOperationalIntentEvidence();
    MigrationOperationalIntentEvidence(
        const MigrationOperationalIntentEvidence &) = delete;
    MigrationOperationalIntentEvidence &operator=(
        const MigrationOperationalIntentEvidence &) = delete;
    MigrationOperationalIntentEvidence(
        MigrationOperationalIntentEvidence &&) = delete;
    MigrationOperationalIntentEvidence &operator=(
        MigrationOperationalIntentEvidence &&) = delete;
    bool valid() const;

private:
    void clear();
    bool valid_;
    uint64_t observation_serial_;
    MigrationOperationalIntentRecord record_;

    friend class AtomicMigrationOperationalIntentStore;
    friend class ProductionMigrationBootGuard;
    friend class ProductionRescueOtaPreTlsEvidenceVerifier;
    friend class Role1CutoverParkingOrchestrator;
};

// One-shot proof that the exact first-arm operational intent was written and
// freshly read back from both fixed slots.  It contains no public constructor,
// is not a durable substitute for the slots, and can be consumed only by the
// authority's coordinator-only first-arm path.
class MigrationOperationalIntentStagePermit final {
public:
    MigrationOperationalIntentStagePermit();
    ~MigrationOperationalIntentStagePermit();
    MigrationOperationalIntentStagePermit(
        const MigrationOperationalIntentStagePermit &) = delete;
    MigrationOperationalIntentStagePermit &operator=(
        const MigrationOperationalIntentStagePermit &) = delete;
    MigrationOperationalIntentStagePermit(
        MigrationOperationalIntentStagePermit &&) = delete;
    MigrationOperationalIntentStagePermit &operator=(
        MigrationOperationalIntentStagePermit &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    class AtomicMigrationOperationalIntentStore *issuer_;
    uint64_t issuer_serial_;
    uint64_t intent_slot_generation_[2];
    uint8_t intent_slot_image_sha256_[2][kV5DigestBytes];
    uint64_t current_authority_generation_;
    uint8_t current_authority_image_sha256_[kV5DigestBytes];
    uint64_t next_authority_generation_;
    uint8_t next_authority_image_sha256_[kV5DigestBytes];
    uint64_t board_epoch_;
    uint8_t board_id_[16];
    MigrationMaintenanceIntentIdentity maintenance_intent_;
    MigrationOperationalIntentRecord record_;

    friend class AtomicMigrationOperationalIntentStore;
    friend class AtomicMigrationAuthorityStore;
    friend class TrustedRole1MigrationPlanCoordinator;
};

MigrationOperationalIntentStatus encodeMigrationOperationalIntent(
    const MigrationOperationalIntentRecord &record,
    uint8_t output[kMigrationOperationalIntentEncodedBytes]
);

MigrationOperationalIntentStatus decodeMigrationOperationalIntent(
    const uint8_t *input,
    size_t length,
    MigrationOperationalIntentRecord &record
);

// Builds the only admissible envelope payload.  Signature authorization is
// performed here; the manifest, transaction input and target projection must
// all describe the same V5Operational artifact.  The envelope is fully
// mirrored and read back before this call succeeds, and callers must not
// advance migration authority before success.  The workspace must be writable
// for kMigrationOperationalIntentWorkspaceBytes and must not overlap any input
// object; callers must also prevent concurrent mutation while the entry
// snapshots are copied.  The transaction input is observed but never mutated.
class AtomicMigrationOperationalIntentStore final {
public:
    AtomicMigrationOperationalIntentStore();
    ~AtomicMigrationOperationalIntentStore();
    AtomicMigrationOperationalIntentStore(
        const AtomicMigrationOperationalIntentStore &) = delete;
    AtomicMigrationOperationalIntentStore &operator=(
        const AtomicMigrationOperationalIntentStore &) = delete;
    AtomicMigrationOperationalIntentStore(
        AtomicMigrationOperationalIntentStore &&) = delete;
    AtomicMigrationOperationalIntentStore &operator=(
        AtomicMigrationOperationalIntentStore &&) = delete;

    MigrationOperationalIntentStatus stageVerifiedPlan(
        MigrationOperationalIntentBlobStore &store,
        const OtaManifestV2 &signed_manifest,
        const OtaV2VerificationContext &verification_context,
        const OtaTransactionContractInput &transaction_input,
        const MigrationAuthorityRecord &current_authority,
        const MigrationAuthorityRecord &next_authority,
        uint8_t *workspace,
        size_t workspace_capacity,
        MigrationOperationalIntentStagePermit &permit
    );

    MigrationOperationalIntentStatus loadForAuthority(
        MigrationOperationalIntentBlobStore &store,
        const uint8_t expected_board_id[16],
        uint64_t expected_board_epoch,
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata,
        MigrationOperationalIntentEvidence &evidence
    );

    bool quarantined() const;

#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    using PostSnapshotMutationHookForTesting = void (*)(void *context);
    void setPostSnapshotMutationHookForTesting(
        PostSnapshotMutationHookForTesting hook,
        void *context
    );
#endif

private:
    // The largest staging/readback values live in the process-lifetime owner
    // instead of the 8 KiB Arduino loop stack.  Production owners are created
    // before any listener is admitted and reside in internal RAM.
    static constexpr size_t kPrivateWorkingFrameBytes = 3072;
    alignas(max_align_t) uint8_t
        private_working_frame_[kPrivateWorkingFrameBytes];
    bool private_working_frame_in_use_;

    MigrationOperationalIntentStatus consumeStagePermitBinding(
        MigrationOperationalIntentStagePermit &permit,
        MigrationOperationalIntentBlobStore &store,
        const MigrationAuthorityRecord &current_authority,
        const MigrationAuthorityRecord &next_authority,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    MigrationOperationalIntentStatus revalidateConsumedStageBinding(
        MigrationOperationalIntentBlobStore &store,
        uint64_t issuer_serial,
        const uint64_t slot_generations[2],
        const uint8_t slot_image_sha256[2][kV5DigestBytes]
    );
    MigrationOperationalIntentStatus captureMirroredSlotBinding(
        MigrationOperationalIntentBlobStore &store,
        uint64_t slot_generations[2],
        uint8_t slot_image_sha256[2][kV5DigestBytes]
    );
    MigrationOperationalIntentStatus revalidateMirroredSlotBinding(
        MigrationOperationalIntentBlobStore &store,
        const uint64_t slot_generations[2],
        const uint8_t slot_image_sha256[2][kV5DigestBytes]
    );

    uint64_t observation_serial_;
    uint64_t stage_permit_serial_;
    bool stage_permit_outstanding_;
    bool quarantined_;
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    PostSnapshotMutationHookForTesting post_snapshot_mutation_hook_;
    void *post_snapshot_mutation_context_;
#endif

    friend class AtomicMigrationAuthorityStore;
    friend class TrustedRole1MigrationPlanCoordinator;
};

} // namespace production
} // namespace rangelink
