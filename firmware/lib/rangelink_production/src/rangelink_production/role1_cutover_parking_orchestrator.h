#pragma once

#include <stddef.h>
#include <stdint.h>

#include "rangelink_production/migration_lifecycle.h"
#include "rangelink_production/migration_operational_intent.h"
#include "rangelink_production/platform_role1_migration_boot_reconciler.h"
#include "rangelink_production/role1_migration_transport_journal.h"
#include "rangelink_production/trusted_role1_migration_plan.h"

namespace rangelink {
namespace production {

// Authenticated transport data projected into the cutover coordinator.  The
// caller is still required to provide the exact durable Consumed transport
// record; matching fields here cannot manufacture a campaign authority.
struct Role1CutoverParkingAuthenticatedRequest {
    core::RequestId campaign_operation_id;
    OtaManifestV2 signed_operational_manifest;
};

class Role1CutoverParkingEvidenceSource;

// One-shot result of verifying the caller's signed V5Operational manifest
// with a context reconstructed from the current protected OTA key/policy.
// The request never carries a verification key or transaction source/root.
class VerifiedRole1OperationalTarget final {
public:
    VerifiedRole1OperationalTarget();
    ~VerifiedRole1OperationalTarget();
    VerifiedRole1OperationalTarget(
        const VerifiedRole1OperationalTarget &) = delete;
    VerifiedRole1OperationalTarget &operator=(
        const VerifiedRole1OperationalTarget &) = delete;
    VerifiedRole1OperationalTarget(
        VerifiedRole1OperationalTarget &&) = delete;
    VerifiedRole1OperationalTarget &operator=(
        VerifiedRole1OperationalTarget &&) = delete;
    bool valid() const;

private:
    void clear();

    bool valid_;
    Role1CutoverParkingEvidenceSource *issuer_;
    uint64_t issuer_serial_;
    bool initial_arm_;
    uint64_t authority_record_generation_;
    uint8_t authority_image_sha256_[kV5DigestBytes];
    OtaV2VerificationContext context_;
    OtaTransactionContractInput input_;
    uint8_t target_authorization_[kV5DigestBytes];

    friend class Role1CutoverParkingEvidenceSource;
    friend class Role1CutoverParkingOrchestrator;
};

enum class Role1CutoverParkingEvidenceStatus : uint8_t {
    Ok = 0,
    Unavailable,
    InvalidState,
    StorageFailure,
    Quarantined,
};

// Local trusted evidence factory.  Implementations own capsule/image
// verifiers and may return only the existing non-copyable one-shot evidence
// objects.  They are called only after the orchestrator freshly loads the
// authority root for the current step.
class Role1CutoverParkingEvidenceSource {
public:
    virtual ~Role1CutoverParkingEvidenceSource();
    // Implementations must reconstruct `trusted_context` from a fresh decoded
    // protected state and compiled product policy in this call, then invoke
    // verifyAndSealOperationalTarget().  Caller bytes are never a context.
    virtual Role1CutoverParkingEvidenceStatus issueVerifiedOperationalTarget(
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata,
        const MigrationOperationalIntentRecord *existing_intent,
        const OtaManifestV2 &signed_manifest,
        const OtaReceiptLink &verified_maintenance_predecessor,
        VerifiedRole1OperationalTarget &target
    ) = 0;
    virtual Role1CutoverParkingEvidenceStatus issueRuntimeAndCommitCapsule(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime,
        V5LoadedCapsuleEvidence &commit_capsule
    ) = 0;
    virtual Role1CutoverParkingEvidenceStatus issueRuntime(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime
    ) = 0;
    virtual Role1CutoverParkingEvidenceStatus issueRuntimeAndLifecycle(
        AtomicMigrationAuthorityStore &authority,
        MigrationRuntimeEvidence &runtime,
        MigrationLifecycleAttestation &lifecycle
    ) = 0;

    // Consumes an opaque target issued by this exact source and scrubs every
    // projected context/value. This is the read-only ingress preflight sink;
    // it exposes no mutation authority or caller-supplied verification data.
    bool consumeAndDiscardVerifiedOperationalTarget(
        VerifiedRole1OperationalTarget &target,
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata
    );

protected:
    Role1CutoverParkingEvidenceSource();
    bool verifyAndSealOperationalTarget(
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata,
        const MigrationOperationalIntentRecord *existing_intent,
        const OtaManifestV2 &signed_manifest,
        const OtaV2VerificationContext &trusted_context,
        const OtaReceiptLink &verified_maintenance_predecessor,
        VerifiedRole1OperationalTarget &target
    );

private:
    bool consumeVerifiedOperationalTarget(
        VerifiedRole1OperationalTarget &target,
        const MigrationAuthorityRecord &authority,
        const MigrationAuthorityMetadata &metadata,
        OtaV2VerificationContext &context,
        OtaTransactionContractInput &input,
        uint8_t authorization[kV5DigestBytes],
        bool &initial_arm
    );

    uint64_t target_serial_;
    bool target_outstanding_;

    friend class Role1CutoverParkingOrchestrator;
};

struct Role1RescueMaintenanceBootSelection {
    uint64_t authority_record_generation;
    uint8_t authority_image_sha256[kV5DigestBytes];
    uint64_t board_epoch;
    uint8_t board_id[16];
    OtaPartitionIdentity rescue_partition;
    uint32_t rescue_image_length;
    uint8_t rescue_image_sha256[kV5DigestBytes];
    OtaJournalPhase authorized_journal_phase;
    uint64_t ota_journal_generation;
    uint8_t ota_transaction_digest[kV5DigestBytes];
    uint64_t maintenance_intent_generation;
    uint8_t maintenance_intent_digest[kV5DigestBytes];
};

enum class Role1RescueMaintenanceBootSelectionStatus : uint8_t {
    Selected = 0,
    AlreadySelected,
    Prepared,
    InvalidCapability,
    EvidenceDrift,
    PlatformFailure,
    UnsafePlatformState,
};

// Only the orchestrator may consume a capability or dispatch the resulting
// immutable target.  ImageVerified uses a two-step prepare/apply sequence so
// BOOT_SELECTED is durably committed and read back before platform otadata is
// touched.  A reboot at BOOT_SELECTED must mint a fresh capability; there is
// no public/raw-selection recovery entry point.
class Role1RescueMaintenanceBootSelector {
public:
    virtual ~Role1RescueMaintenanceBootSelector() {}

protected:
    Role1RescueMaintenanceBootSelector() {}
    virtual Role1RescueMaintenanceBootSelectionStatus applySelection(
        const Role1RescueMaintenanceBootSelection &selection
    ) = 0;

private:
    Role1RescueMaintenanceBootSelectionStatus consumeCapability(
        MigrationRescueMaintenanceBootSelectionCapability &capability,
        Role1RescueMaintenanceBootSelection &selection
    );
    Role1RescueMaintenanceBootSelectionStatus
    authorizeBootSelectedCommit(
        MigrationRescueMaintenanceBootSelectionCapability &capability
    );
    Role1RescueMaintenanceBootSelectionStatus select(
        MigrationRescueMaintenanceBootSelectionCapability &capability
    );

    friend class Role1CutoverParkingOrchestrator;
};

enum class Role1CutoverParkingStatus : uint8_t {
    PreflightAccepted = 0,
    PeerReplicationRequired,
    AuthorityPeersArmed,
    LegacyForbiddenCommitted,
    ParkingTransactionCommitted,
    BootSelectionJournalCommitted,
    BootSelectionApplied,
    BootSelectionAlreadyApplied,
    NeedsFreshEvidence,
    InvalidArgument,
    CampaignMismatch,
    RequestRejected,
    TransportFailure,
    AuthorityFailure,
    IntentFailure,
    LifecycleFailure,
    JournalFailure,
    EvidenceFailure,
    BootSelectionFailure,
    RecoveryRequired,
    Quarantined,
};

// Process-lifetime, single-borrow working storage for the cutover state
// machine.  Keeping the value-bearing evidence and journal aggregates here
// prevents the Arduino loop task from carrying several kilobytes of nested
// frames while preserving the one-shot capabilities' constructors,
// destructors, and secure clearing.  It is deliberately non-copyable and an
// overlapping preflight/advance is rejected rather than sharing evidence.
class Role1CutoverParkingWorkspace final {
public:
    Role1CutoverParkingWorkspace();
    ~Role1CutoverParkingWorkspace();
    Role1CutoverParkingWorkspace(
        const Role1CutoverParkingWorkspace &) = delete;
    Role1CutoverParkingWorkspace &operator=(
        const Role1CutoverParkingWorkspace &) = delete;

#if defined(RANGELINK_NATIVE_TESTING)
    bool cleanForTesting() const;
#endif

private:
    bool acquire();
    void release();
    void resetValues();

    bool active_;
    Role1MigrationTransportBootDecision transport_decision_;
    Role1MigrationTransportBootDecision reloaded_transport_decision_;
    Role1MigrationTransportRecord verified_transport_;
    Role1MigrationTransportRecord reloaded_transport_;
    // Exact-image comparison scratch for the two transport records above.
    // Encoding them into locals made the comparison helper a 1,568-byte
    // reachable frame, which the production stack budget rejects.
    uint8_t transport_compare_left_[kRole1MigrationTransportJournalEncodedBytes];
    uint8_t transport_compare_right_[kRole1MigrationTransportJournalEncodedBytes];
    OtaReceiptLink verified_maintenance_predecessor_;
    MigrationOperationalIntentEvidence intent_evidence_;
    VerifiedRole1OperationalTarget verified_target_;
    OtaV2VerificationContext trusted_context_;
    OtaTransactionContractInput trusted_input_;
    uint8_t target_authorization_[kV5DigestBytes];
    MigrationRuntimeEvidence runtime_;
    MigrationLifecycleAttestation lifecycle_attestation_;
    V5LoadedCapsuleEvidence capsule_;
    AcceptedParkedRescueContinuationPermit continuation_;
    OtaDurableAuthorityAcceptance acceptance_;
    VerifiedOtaTransaction transaction_;
    MigrationRescueMaintenancePermit maintenance_permit_;
    MigrationRescueMaintenanceBootSelectionCapability selection_capability_;

    friend class Role1CutoverParkingWorkspaceGuard;
    friend class Role1CutoverParkingOrchestrator;
};

// Advances at most one irreversible durable boundary per call.  Every call
// starts from fresh authority/intent/lifecycle/OTA reads, making it safe to
// repeat after a power cut.  The only external side-effect authority is the
// final single-use boot-selection capability handed directly to `selector`.
class Role1CutoverParkingOrchestrator final {
public:
    Role1CutoverParkingOrchestrator(
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicMigrationOperationalIntentStore &intent,
        MigrationOperationalIntentBlobStore &intent_blobs,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        OtaJournalRecord &ota_record,
        AtomicRole1MigrationTransportJournal &transport,
        Role1MigrationTransportJournalBlobStore &transport_blobs,
        Role1MigrationTransportRecord &transport_record,
        Role1MigrationConsumedLiveRootVerifier &live_root_verifier
    );
    ~Role1CutoverParkingOrchestrator();
    Role1CutoverParkingOrchestrator(
        const Role1CutoverParkingOrchestrator &) = delete;
    Role1CutoverParkingOrchestrator &operator=(
        const Role1CutoverParkingOrchestrator &) = delete;

    // Read-only admission gate used before the composite normal-writer latch.
    // It freshly loads every protected root, proves the accepted parked
    // predecessor, verifies the signed operational target with the protected
    // OTA key/policy, consumes the opaque proof, and performs no durable write.
    static Role1CutoverParkingStatus preflightInitialRequest(
        const Role1CutoverParkingAuthenticatedRequest &request,
        Role1CutoverParkingEvidenceSource &evidence_source,
        Role1CutoverParkingWorkspace &working,
        AtomicMigrationAuthorityStore &authority,
        MigrationAuthorityBlobStore &authority_blobs,
        MigrationAuthorityCommitJournal &authority_journal,
        MigrationAuthorityRecord &authority_record,
        MigrationAuthorityMetadata &authority_metadata,
        AtomicMigrationLifecycleLatch &lifecycle,
        MigrationLifecycleBlobStore &lifecycle_blobs,
        AtomicOtaJournalStore &ota_journal,
        OtaJournalBlobStore &ota_blobs,
        OtaJournalRecord &ota_record,
        uint8_t *workspace,
        size_t workspace_capacity
    );

    Role1CutoverParkingStatus advance(
        const Role1CutoverParkingAuthenticatedRequest &request,
        Role1CutoverParkingEvidenceSource &evidence_source,
        Role1RescueMaintenanceBootSelector &selector,
        Role1CutoverParkingWorkspace &working,
        const uint8_t *cutover_legacy_image,
        size_t cutover_legacy_length,
        uint8_t *workspace,
        size_t workspace_capacity
    );

private:
    AtomicMigrationAuthorityStore &authority_;
    MigrationAuthorityBlobStore &authority_blobs_;
    MigrationAuthorityCommitJournal &authority_journal_;
    MigrationAuthorityRecord &authority_record_;
    MigrationAuthorityMetadata &authority_metadata_;
    AtomicMigrationOperationalIntentStore &intent_;
    MigrationOperationalIntentBlobStore &intent_blobs_;
    AtomicMigrationLifecycleLatch &lifecycle_;
    MigrationLifecycleBlobStore &lifecycle_blobs_;
    AtomicOtaJournalStore &ota_journal_;
    OtaJournalBlobStore &ota_blobs_;
    OtaJournalRecord &ota_record_;
    AtomicRole1MigrationTransportJournal &transport_;
    Role1MigrationTransportJournalBlobStore &transport_blobs_;
    Role1MigrationTransportRecord &transport_record_;
    Role1MigrationConsumedLiveRootVerifier &live_root_verifier_;
    TrustedRole1MigrationPlanCoordinator coordinator_;
    bool active_;
};

} // namespace production
} // namespace rangelink
