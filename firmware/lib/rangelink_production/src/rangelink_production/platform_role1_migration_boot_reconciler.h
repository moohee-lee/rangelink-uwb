#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/role1_replay_floor_catchup.h"
#include "rangelink_production/trusted_role1_migration_plan.h"

namespace rangelink {
namespace production {

// Result of a fresh, read-only verification of every durable root referenced
// by a Consumed Role-1 transport record.  None of the mismatch values is a
// normal-runtime permit; callers must keep the compatibility runtime closed.
enum class Role1MigrationConsumedLiveRootStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    ResourceLimit,
    TransportMismatch,
    StateFailure,
    StateMismatch,
    CapsuleFailure,
    CapsuleMismatch,
    AuthorityFailure,
    AuthorityMismatch,
    LifecycleFailure,
    RescueEvidenceMismatch,
    JournalFailure,
    JournalMismatch,
    Quarantined,
};

class Role1MigrationConsumedLiveRootVerifier {
public:
    virtual ~Role1MigrationConsumedLiveRootVerifier() {}
    virtual bool verifyConsumedLiveRoots(
        const Role1MigrationTransportRecord &consumed
    ) = 0;
    virtual Role1MigrationConsumedLiveRootStatus lastStatus() const = 0;
};

// Production verifier for the post-merge boot boundary. It reconstructs all
// roots from physical stores; caller-supplied metadata is never trusted. A v4
// root newer than the recorded merged root is allowed only with identical
// board/pairing identity and monotonic replay floors. The exact merged root
// remains anchored by capsule, authority, lifecycle and the transport receipt.
class ProductionRole1MigrationConsumedLiveRootVerifier final
    : public Role1MigrationConsumedLiveRootVerifier {
public:
    ProductionRole1MigrationConsumedLiveRootVerifier(
        AtomicPersistentStore &v4_store,
        AtomicPersistentStore::ScratchLease &v4_scratch,
        StateBlobStore &v4_blobs,
        V5CapsuleBlobStore &capsule_blobs,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        MigrationEvidenceVerifier &rescue_evidence_verifier,
        OtaJournalBlobStore &ota_blobs,
        PersistentState &live_state,
        Role1MigrationBootWorkingSet &working_set
    );

    bool verifyConsumedLiveRoots(
        const Role1MigrationTransportRecord &consumed
    ) override;
    Role1MigrationConsumedLiveRootStatus lastStatus() const override;

private:
    AtomicPersistentStore &v4_store_;
    AtomicPersistentStore::ScratchLease &v4_scratch_;
    StateBlobStore &v4_blobs_;
    V5CapsuleBlobStore &capsule_blobs_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    AtomicMigrationLifecycleLatch &lifecycle_;
    MigrationLifecycleBlobStore &lifecycle_blobs_;
    MigrationEvidenceVerifier &rescue_evidence_verifier_;
    OtaJournalBlobStore &ota_blobs_;
    PersistentState &live_state_;
    Role1MigrationBootWorkingSet &working_set_;
    Role1MigrationConsumedLiveRootStatus last_status_;
};

enum class ProductionRole1MigrationBootStatus : uint8_t {
    NoCampaign = 0,
    StickyPreparation,
    StickyMaintenance,
    StickyTransportResume,
    AwaitingFreshTerminalProof,
    RecoveryRequired,
    NormalRuntimeAllowed,
    InvalidArgument,
    InvalidState,
    ResourceLimit,
    Quarantined,
};

struct ProductionRole1MigrationBootResult {
    ProductionRole1MigrationBootStatus status;
    Role1MigrationTransportStatus transport_status;
    TrustedRole1MigrationPlanStatus plan_status;
    Role1MigrationTransportStage transport_stage;
    bool normal_runtime_allowed;
};

// Single owner for Flow B boot ordering.  In the presence of any transport
// campaign, normalRuntimeAllowed() can become true only after:
//   (1) a complete Terminal exact-write is durable,
//   (2) ParkedRescue is accepted and physical OTA is exact logical NONE,
//   (3) v4 -> capsule -> authority -> lifecycle catch-up completes,
//   (4) the transport journal is freshly read as Consumed, and
//   (5) every live root above passes the production verifier.
class ProductionRole1MigrationBootReconciler final {
public:
    ProductionRole1MigrationBootReconciler(
        AtomicRole1MigrationTransportJournal &transport,
        Role1MigrationTransportJournalBlobStore &transport_blobs,
        ProductionRole1MigrationPlanOwner &plan_owner,
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        Role1MigrationReplayFloorMergeVerifier &floor_merge_verifier,
        Role1MigrationConsumedLiveRootVerifier &live_root_verifier,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    ProductionRole1MigrationBootResult reconcile(
        Role1MigrationTransportRecord &transport_record,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        OtaJournalRecord &ota_record,
        const OtaTerminalReceipt *fresh_terminal_receipt,
        VerifiedOtaTerminalReceipt *fresh_terminal_proof,
        V5LoadedCapsuleEvidence *fresh_capsule
    );

    bool normalRuntimeAllowed() const;

private:
    ProductionRole1MigrationBootResult result(
        ProductionRole1MigrationBootStatus status,
        Role1MigrationTransportStatus transport_status,
        TrustedRole1MigrationPlanStatus plan_status,
        Role1MigrationTransportStage stage,
        bool allow_normal_runtime
    );

    AtomicRole1MigrationTransportJournal &transport_;
    Role1MigrationTransportJournalBlobStore &transport_blobs_;
    ProductionRole1MigrationPlanOwner &plan_owner_;
    AtomicMigrationAuthorityStore &authority_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    AtomicOtaJournalStore &ota_journal_;
    OtaJournalBlobStore &ota_blobs_;
    Role1MigrationReplayFloorMergeVerifier &floor_merge_verifier_;
    Role1MigrationConsumedLiveRootVerifier &live_root_verifier_;
    uint8_t *workspace_;
    size_t workspace_capacity_;
    bool normal_runtime_allowed_;
};

} // namespace production
} // namespace rangelink
