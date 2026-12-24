#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/ota_reconciliation.h"

namespace rangelink {
namespace production {

// The frozen v4 source is still a value-bearing part of the migration root.
// Role-3 may read this exact image while finalizing cutover, but it must never
// link a v4 writer.  The view must not alias the operational boot workspace.
struct V5OperationalLegacySourceView {
    const uint8_t *data;
    size_t length;
};

struct V5OperationalBootContext {
    const OtaBootObservation *fresh_observation;
    uint64_t observation_sequence;
    V5OperationalLegacySourceView frozen_legacy_source;
};

enum class V5OperationalForwardRollbackState : uint8_t {
    NotApplicable = 0,
    StableActive,
    CoordinatorRequired,
    RollbackRequired,
    RollbackObserved,
    ForwardCommitPending,
    Quarantined,
};

struct V5OperationalForwardRollbackDecision {
    V5OperationalForwardRollbackState state;
    OtaReconcileAction coordinator_action;
    OtaReconcileReason reason;
};

// Pure, allocation-free contract for the future ACTIVE operational updater.
// It never performs a flash, boot-selection, journal or authority mutation.
// In particular, RollbackRequired is meaningful only for an exact
// V5Operational -> V5Operational transaction at the unchanged secure floor.
V5OperationalForwardRollbackDecision
evaluateV5OperationalForwardRollback(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    const OtaBootObservation &fresh_observation
);

// Cross-root gate for the Role-3 OTA journal.  ACTIVE can never be authorized
// from an absent generation-0 journal or from a load that recovered one corrupt
// peer.  The terminal RescueToOperational receipt remains the authority-bound
// predecessor of the exact logical-NONE successor.
bool v5OperationalJournalRootExact(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    bool journal_has_active_slot,
    bool journal_recovered_from_corrupt_peer
);

enum class V5OperationalBootCheckpoint : uint8_t {
    Invalid = 0,
    CutoverArmedConfirmed,
    ActiveConfirmedPendingConsume,
    ActiveLogicalNone,
    ActiveForwardTransaction,
    RecoveryRequired,
    Quarantined,
};

enum class V5OperationalBootStepStatus : uint8_t {
    Ok = 0,
    InvalidArgument,
    ResourceLimit,
    EvidenceMismatch,
    StorageFailure,
    RecoveryRequired,
    Quarantined,
};

struct V5OperationalBootInspection {
    V5OperationalBootCheckpoint checkpoint;
    V5OperationalBootStepStatus status;
    MigrationAuthorityStatus authority_status;
    OtaJournalStatus journal_status;
    V5CapsuleStatus capsule_status;
    MigrationLifecycleStatus lifecycle_status;
    V5OperationalForwardRollbackDecision forward_rollback;
};

enum class ProductionV5OperationalBootStatus : uint8_t {
    ActiveRuntimeReady = 0,
    RecoveryRequired,
    ForwardRollbackRequired,
    InvalidArgument,
    ResourceLimit,
    EvidenceMismatch,
    StorageFailure,
    Quarantined,
};

struct ProductionV5OperationalBootResult {
    ProductionV5OperationalBootStatus status;
    V5OperationalBootCheckpoint checkpoint;
    V5OperationalBootStepStatus step_status;
    V5OperationalForwardRollbackDecision forward_rollback;
    bool active_runtime_allowed;
};

// Signed, local platform boundary.  A production implementation must
// independently re-read the running operational image, inactive rescue image,
// hardware secure-version floor and immutable board identity.  Returning true
// does not mint a capability; AtomicMigrationAuthorityStore remains the only
// issuer of V5ActiveWritePermit.
class V5OperationalLiveRootVerifier {
public:
    virtual ~V5OperationalLiveRootVerifier() {}

    virtual bool verifyActivationCandidate(
        const MigrationAuthorityRecord &cutover_root,
        const OtaJournalRecord &confirmed_journal,
        const OtaBootObservation &fresh_observation
    ) = 0;

    virtual bool verifyActiveLiveRoots(
        const MigrationAuthorityRecord &active_root,
        const MigrationAuthorityMetadata &authority_metadata,
        const V5CapsuleMetadata &capsule_metadata,
        uint8_t capsule_slot,
        const PersistentState &decoded_state,
        const OtaJournalRecord &logical_none_journal,
        const OtaBootObservation &fresh_observation
    ) = 0;
};

// Narrow seam used to power-cut test the durable ordering without exposing a
// boolean feature gate.  The final method must return Ok only after placing a
// valid V5ActiveWritePermit in `permit`.
class V5OperationalBootRootOps {
public:
    virtual ~V5OperationalBootRootOps() {}

    virtual V5OperationalBootInspection inspect(
        const V5OperationalBootContext &context,
        V5ActiveWritePermit &permit
    ) = 0;
    virtual V5OperationalBootStepStatus commitOrVerifyActive(
        const V5OperationalBootContext &context
    ) = 0;
    virtual V5OperationalBootStepStatus consumeConfirmedTerminal() = 0;
    virtual V5OperationalBootStepStatus verifyLiveRootsAndIssuePermit(
        const V5OperationalBootContext &context,
        V5ActiveWritePermit &permit
    ) = 0;
    virtual bool activePermitReady(
        const V5ActiveWritePermit &permit
    ) const = 0;
};

// Durable-order coordinator for cutover activation.  It intentionally has no
// retry loop: a failed persistence callback returns RecoveryRequired and the
// next boot starts from a freshly inspected checkpoint.  ActiveRuntimeReady
// does not by itself authorize a production normal-state writer: that writer
// additionally needs a coordinator that publishes commitActive's adjacent
// capsule into the authority WAL and recovers PromotionRequired after every
// power cut.  Until that owner is linked, production_main must remain closed.
class ProductionV5OperationalBoot final {
public:
    explicit ProductionV5OperationalBoot(V5OperationalBootRootOps &roots);

    ProductionV5OperationalBootResult reconcile(
        const V5OperationalBootContext &context,
        V5ActiveWritePermit &permit
    );

private:
    ProductionV5OperationalBootResult result(
        ProductionV5OperationalBootStatus status,
        V5OperationalBootCheckpoint checkpoint,
        V5OperationalBootStepStatus step_status,
        const V5OperationalForwardRollbackDecision &forward_rollback,
        bool active_runtime_allowed
    ) const;

    V5OperationalBootRootOps &roots_;
};

// Concrete core adapter over the existing atomic A/B stores.  It performs no
// radio or service mutation and is therefore suitable for Role-3 boot
// composition once production_main obtains the platform observations.
class AtomicV5OperationalBootRootOps final
    : public V5OperationalBootRootOps {
public:
    AtomicV5OperationalBootRootOps(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        AtomicV5CapsuleStore &capsules,
        V5CapsuleBlobStore &capsule_blobs,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        MigrationEvidenceVerifier &migration_evidence,
        V5OperationalLiveRootVerifier &live_roots,
        PersistentState &decoded_state,
        uint8_t *workspace,
        size_t workspace_capacity
    );
    ~AtomicV5OperationalBootRootOps() override;

    V5OperationalBootInspection inspect(
        const V5OperationalBootContext &context,
        V5ActiveWritePermit &permit
    ) override;
    V5OperationalBootStepStatus commitOrVerifyActive(
        const V5OperationalBootContext &context
    ) override;
    V5OperationalBootStepStatus consumeConfirmedTerminal() override;
    V5OperationalBootStepStatus verifyLiveRootsAndIssuePermit(
        const V5OperationalBootContext &context,
        V5ActiveWritePermit &permit
    ) override;
    bool activePermitReady(
        const V5ActiveWritePermit &permit
    ) const override;

#if defined(RANGELINK_NATIVE_TESTING)
    bool pendingReceiptClearedForTesting() const;
#endif

private:
    V5OperationalBootStepStatus loadRoots(
        const V5OperationalBootContext &context,
        bool require_legacy_source
    );
    V5OperationalBootCheckpoint classifyCheckpoint() const;
    void invalidatePermit(V5ActiveWritePermit &permit);
    void clearPendingReceipt();
    V5OperationalBootStepStatus mapAuthority(
        MigrationAuthorityStatus status
    ) const;
    V5OperationalBootStepStatus mapJournal(OtaJournalStatus status) const;
    V5OperationalBootStepStatus mapCapsule(V5CapsuleStatus status) const;
    V5OperationalBootStepStatus mapLifecycle(
        MigrationLifecycleStatus status
    ) const;

    AtomicMigrationAuthorityStore &authority_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    AtomicOtaJournalStore &ota_journal_;
    OtaJournalBlobStore &ota_blobs_;
    AtomicV5CapsuleStore &capsules_;
    V5CapsuleBlobStore &capsule_blobs_;
    AtomicMigrationLifecycleLatch &lifecycle_;
    MigrationLifecycleBlobStore &lifecycle_blobs_;
    MigrationEvidenceVerifier &migration_evidence_;
    V5OperationalLiveRootVerifier &live_roots_;
    PersistentState &decoded_state_;
    uint8_t *workspace_;
    size_t workspace_capacity_;

    MigrationAuthorityRecord authority_record_;
    MigrationAuthorityMetadata authority_metadata_;
    OtaJournalRecord ota_record_;
    V5CapsuleMetadata capsule_metadata_;
    MigrationAuthorityStatus authority_status_;
    OtaJournalStatus journal_status_;
    V5CapsuleStatus capsule_status_;
    MigrationLifecycleStatus lifecycle_status_;
    V5OperationalBootCheckpoint checkpoint_;
    OtaTerminalReceipt pending_receipt_;
    OtaDurableAuthorityAcceptance pending_acceptance_;
    bool pending_receipt_valid_;
};

} // namespace production
} // namespace rangelink
