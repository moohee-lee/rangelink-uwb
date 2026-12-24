#include "rangelink_production/platform_v5_operational_boot.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"

namespace rangelink {
namespace production {
namespace {

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    return CryptoProvider::constantTimeEqual(left, right, length);
}

bool partitionEqual(
    const OtaPartitionIdentity &left,
    const OtaPartitionIdentity &right
) {
    return otaPartitionIdentityEqual(left, right);
}

OtaPartitionIdentity migrationPartition(
    const MigrationRescueIdentity &identity
) {
    OtaPartitionIdentity partition = {};
    partition.slot = identity.partition_subtype ==
            kMigrationOta1PartitionSubtype
        ? OtaImageSlot::Ota1 : OtaImageSlot::Ota0;
    partition.address = identity.partition_address;
    partition.size = identity.partition_size;
    return partition;
}

bool capabilityIsV5Operational(
    const OtaImageCapabilityBinding &capability
) {
    return capability.role == OtaImageRole::V5Operational &&
        capability.reader_abi >= kMigrationV5ReaderAbi &&
        capability.writer_schema == kOtaV5StateSchemaVersion &&
        (capability.readable_schema_mask &
         otaReadableSchemaBit(kOtaV5StateSchemaVersion)) != 0 &&
        capability.journal_abi == kRangeLinkOtaJournalAbi &&
        capability.authority_abi == kRangeLinkMigrationAuthorityAbi;
}

bool transactionSourceMatchesActive(
    const OtaJournalTransaction &transaction,
    const MigrationAuthorityRecord &authority
) {
    const MigrationRescueIdentity &source = authority.primary_image;
    return capabilityIsV5Operational(transaction.source_capability) &&
        transaction.source_capability.verified_image_length ==
            source.image_length &&
        partitionEqual(transaction.source_partition,
                       migrationPartition(source)) &&
        transaction.source_image_size == source.image_length &&
        transaction.source_software_version == source.software_version &&
        transaction.source_secure_version == source.secure_version &&
        bytesEqual(transaction.source_image_digest, source.image_sha256,
                   sizeof(source.image_sha256));
}

bool observedImageMatches(
    const OtaObservedImage &observed,
    const MigrationRescueIdentity &expected
) {
    return observed.evidence_status == OtaImageEvidenceStatus::Verified &&
        observed.state == OtaPlatformImageState::Valid &&
        capabilityIsV5Operational(observed.capability) &&
        partitionEqual(observed.partition, migrationPartition(expected)) &&
        observed.image_size == expected.image_length &&
        observed.software_version == expected.software_version &&
        observed.secure_version == expected.secure_version &&
        bytesEqual(observed.image_digest, expected.image_sha256,
                   sizeof(expected.image_sha256));
}

bool logicalNone(const OtaJournalRecord &record) {
    return validateOtaJournalRecord(record) == OtaJournalStatus::Ok &&
        record.phase == OtaJournalPhase::None &&
        record.transaction.kind == OtaTransactionKind::Unknown;
}

[[maybe_unused]] bool rangesOverlap(
    const uint8_t *left,
    size_t left_length,
    const uint8_t *right,
    size_t right_length
) {
    if (left == nullptr || right == nullptr || left_length == 0 ||
        right_length == 0) {
        return false;
    }
    const uintptr_t left_begin = reinterpret_cast<uintptr_t>(left);
    const uintptr_t right_begin = reinterpret_cast<uintptr_t>(right);
    if (left_begin > UINTPTR_MAX - left_length ||
        right_begin > UINTPTR_MAX - right_length) {
        return true;
    }
    const uintptr_t left_end = left_begin + left_length;
    const uintptr_t right_end = right_begin + right_length;
    return left_begin < right_end && right_begin < left_end;
}

V5OperationalForwardRollbackDecision forwardDecision(
    V5OperationalForwardRollbackState state,
    OtaReconcileAction action,
    OtaReconcileReason reason
) {
    const V5OperationalForwardRollbackDecision decision = {
        state, action, reason,
    };
    return decision;
}

V5OperationalForwardRollbackDecision invalidForwardDecision() {
    return forwardDecision(
        V5OperationalForwardRollbackState::Quarantined,
        OtaReconcileAction::Quarantine,
        OtaReconcileReason::IdentityMismatch);
}

} // namespace

V5OperationalForwardRollbackDecision
evaluateV5OperationalForwardRollback(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    const OtaBootObservation &fresh_observation
) {
    if (authority.phase != MigrationPhase::Active ||
        fresh_observation.status != OtaObservationStatus::Complete ||
        fresh_observation.current_boot_session_nonce == 0) {
        return invalidForwardDecision();
    }

    if (logicalNone(journal)) {
        const bool stable =
            fresh_observation.journal_quality == OtaJournalQuality::Clean &&
            fresh_observation.local_health == OtaLocalHealth::Passed &&
            fresh_observation.hardware_secure_floor_status ==
                OtaHardwareSecureFloorStatus::Complete &&
            fresh_observation.hardware_secure_floor ==
                authority.secure_floor.observed_hardware_secure_floor &&
            fresh_observation.hardware_secure_floor ==
                authority.primary_image.secure_version &&
            partitionEqual(fresh_observation.running_partition,
                           migrationPartition(authority.primary_image)) &&
            partitionEqual(fresh_observation.boot_partition,
                           migrationPartition(authority.primary_image)) &&
            observedImageMatches(fresh_observation.running_image,
                                 authority.primary_image);
        return stable
            ? forwardDecision(
                  V5OperationalForwardRollbackState::StableActive,
                  OtaReconcileAction::ContinueNormalBoot,
                  OtaReconcileReason::Consistent)
            : invalidForwardDecision();
    }

    if (validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
        journal.transaction.kind != OtaTransactionKind::OperationalUpdate ||
        !transactionSourceMatchesActive(journal.transaction, authority) ||
        !capabilityIsV5Operational(journal.transaction.target_capability) ||
        journal.transaction.target_software_version <=
            journal.transaction.source_software_version ||
        journal.transaction.source_secure_version !=
            authority.secure_floor.observed_hardware_secure_floor ||
        journal.transaction.target_secure_version !=
            journal.transaction.source_secure_version ||
        partitionEqual(journal.transaction.source_partition,
                       journal.transaction.target_partition)) {
        return invalidForwardDecision();
    }

    const OtaReconcileDecision reconciled =
        reconcileOtaBoot(journal, fresh_observation);
    if (reconciled.action == OtaReconcileAction::Quarantine) {
        return forwardDecision(
            V5OperationalForwardRollbackState::Quarantined,
            reconciled.action, reconciled.reason);
    }
    if (reconciled.action == OtaReconcileAction::RollbackRunningImage) {
        return forwardDecision(
            V5OperationalForwardRollbackState::RollbackRequired,
            reconciled.action, reconciled.reason);
    }
    if (reconciled.action ==
            OtaReconcileAction::ResetAfterObservedRollback) {
        return forwardDecision(
            V5OperationalForwardRollbackState::RollbackObserved,
            reconciled.action, reconciled.reason);
    }
    if (journal.phase == OtaJournalPhase::Confirmed &&
        reconciled.action == OtaReconcileAction::ContinueNormalBoot) {
        return forwardDecision(
            V5OperationalForwardRollbackState::ForwardCommitPending,
            reconciled.action, reconciled.reason);
    }
    return forwardDecision(
        V5OperationalForwardRollbackState::CoordinatorRequired,
        reconciled.action, reconciled.reason);
}

bool v5OperationalJournalRootExact(
    const MigrationAuthorityRecord &authority,
    const OtaJournalRecord &journal,
    bool journal_has_active_slot,
    bool journal_recovered_from_corrupt_peer
) {
    if ((authority.phase != MigrationPhase::CutoverArmed &&
         authority.phase != MigrationPhase::Active) ||
        !journal_has_active_slot || journal_recovered_from_corrupt_peer ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
        journal.generation == 0) {
        return false;
    }
    if (authority.phase == MigrationPhase::CutoverArmed) {
        return journal.phase == OtaJournalPhase::Confirmed &&
            journal.transaction.kind ==
                OtaTransactionKind::RescueToOperational;
    }
    if (authority.primary_ota.phase !=
            MigrationBoundOtaPhase::OperationalConfirmed ||
        authority.primary_ota.generation == 0 ||
        authority.primary_ota.generation == UINT64_MAX) {
        return false;
    }
    if (logicalNone(journal)) {
        return journal.generation == authority.primary_ota.generation + 1U;
    }
    if (journal.phase == OtaJournalPhase::Confirmed &&
        journal.transaction.kind == OtaTransactionKind::RescueToOperational) {
        return journal.generation == authority.primary_ota.generation &&
            bytesEqual(
                journal.transaction.transaction_digest,
                authority.primary_ota.transaction_digest,
                sizeof(authority.primary_ota.transaction_digest));
    }
    return journal.generation > authority.primary_ota.generation;
}

ProductionV5OperationalBoot::ProductionV5OperationalBoot(
    V5OperationalBootRootOps &roots
) : roots_(roots) {}

ProductionV5OperationalBootResult ProductionV5OperationalBoot::result(
    ProductionV5OperationalBootStatus status,
    V5OperationalBootCheckpoint checkpoint,
    V5OperationalBootStepStatus step_status,
    const V5OperationalForwardRollbackDecision &forward_rollback,
    bool active_runtime_allowed
) const {
    const ProductionV5OperationalBootResult output = {
        status, checkpoint, step_status, forward_rollback,
        active_runtime_allowed,
    };
    return output;
}

ProductionV5OperationalBootResult ProductionV5OperationalBoot::reconcile(
    const V5OperationalBootContext &context,
    V5ActiveWritePermit &permit
) {
    const V5OperationalBootInspection inspected = roots_.inspect(
        context, permit);
    const V5OperationalForwardRollbackDecision no_forward =
        forwardDecision(
            V5OperationalForwardRollbackState::NotApplicable,
            OtaReconcileAction::Quarantine,
            OtaReconcileReason::ObservationIncomplete);

    if (inspected.checkpoint ==
            V5OperationalBootCheckpoint::ActiveForwardTransaction) {
        return result(
            ProductionV5OperationalBootStatus::ForwardRollbackRequired,
            inspected.checkpoint, inspected.status,
            inspected.forward_rollback, false);
    }
    if (inspected.status != V5OperationalBootStepStatus::Ok) {
        ProductionV5OperationalBootStatus status =
            ProductionV5OperationalBootStatus::RecoveryRequired;
        if (inspected.status == V5OperationalBootStepStatus::InvalidArgument) {
            status = ProductionV5OperationalBootStatus::InvalidArgument;
        } else if (inspected.status ==
                       V5OperationalBootStepStatus::ResourceLimit) {
            status = ProductionV5OperationalBootStatus::ResourceLimit;
        } else if (inspected.status ==
                       V5OperationalBootStepStatus::EvidenceMismatch) {
            status = ProductionV5OperationalBootStatus::EvidenceMismatch;
        } else if (inspected.status ==
                       V5OperationalBootStepStatus::StorageFailure) {
            status = ProductionV5OperationalBootStatus::StorageFailure;
        } else if (inspected.status ==
                       V5OperationalBootStepStatus::Quarantined) {
            status = ProductionV5OperationalBootStatus::Quarantined;
        }
        return result(status, inspected.checkpoint, inspected.status,
                      no_forward, false);
    }

    if (inspected.checkpoint ==
            V5OperationalBootCheckpoint::CutoverArmedConfirmed ||
        inspected.checkpoint == V5OperationalBootCheckpoint::
            ActiveConfirmedPendingConsume) {
        const V5OperationalBootStepStatus activated =
            roots_.commitOrVerifyActive(context);
        if (activated != V5OperationalBootStepStatus::Ok) {
            return result(
                activated == V5OperationalBootStepStatus::Quarantined
                    ? ProductionV5OperationalBootStatus::Quarantined
                    : ProductionV5OperationalBootStatus::RecoveryRequired,
                inspected.checkpoint, activated, no_forward, false);
        }
        const V5OperationalBootStepStatus consumed =
            roots_.consumeConfirmedTerminal();
        if (consumed != V5OperationalBootStepStatus::Ok) {
            return result(
                consumed == V5OperationalBootStepStatus::Quarantined
                    ? ProductionV5OperationalBootStatus::Quarantined
                    : ProductionV5OperationalBootStatus::RecoveryRequired,
                V5OperationalBootCheckpoint::
                    ActiveConfirmedPendingConsume,
                consumed, no_forward, false);
        }
    } else if (inspected.checkpoint !=
                   V5OperationalBootCheckpoint::ActiveLogicalNone) {
        return result(
            ProductionV5OperationalBootStatus::RecoveryRequired,
            inspected.checkpoint,
            V5OperationalBootStepStatus::RecoveryRequired,
            no_forward, false);
    }

    const V5OperationalBootStepStatus ready =
        roots_.verifyLiveRootsAndIssuePermit(context, permit);
    if (ready != V5OperationalBootStepStatus::Ok ||
        !roots_.activePermitReady(permit)) {
        return result(
            ready == V5OperationalBootStepStatus::Quarantined
                ? ProductionV5OperationalBootStatus::Quarantined
                : ready == V5OperationalBootStepStatus::EvidenceMismatch
                    ? ProductionV5OperationalBootStatus::EvidenceMismatch
                    : ProductionV5OperationalBootStatus::RecoveryRequired,
            V5OperationalBootCheckpoint::ActiveLogicalNone,
            ready == V5OperationalBootStepStatus::Ok
                ? V5OperationalBootStepStatus::EvidenceMismatch : ready,
            no_forward, false);
    }
    return result(
        ProductionV5OperationalBootStatus::ActiveRuntimeReady,
        V5OperationalBootCheckpoint::ActiveLogicalNone,
        V5OperationalBootStepStatus::Ok, no_forward, true);
}

#if !defined(RANGELINK_V5_OPERATIONAL_BOOT_COORDINATOR_ONLY)
AtomicV5OperationalBootRootOps::AtomicV5OperationalBootRootOps(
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
) : authority_(authority), authority_blobs_(authority_blobs),
    authority_journal_(authority_journal), ota_journal_(ota_journal),
    ota_blobs_(ota_blobs), capsules_(capsules),
    capsule_blobs_(capsule_blobs), lifecycle_(lifecycle),
    lifecycle_blobs_(lifecycle_blobs),
    migration_evidence_(migration_evidence), live_roots_(live_roots),
    decoded_state_(decoded_state), workspace_(workspace),
    workspace_capacity_(workspace_capacity), authority_record_{},
    authority_metadata_{}, ota_record_{}, capsule_metadata_{},
    authority_status_(MigrationAuthorityStatus::NotLoaded),
    journal_status_(OtaJournalStatus::NotLoaded),
    capsule_status_(V5CapsuleStatus::NotLoaded),
    lifecycle_status_(MigrationLifecycleStatus::NotLoaded),
    checkpoint_(V5OperationalBootCheckpoint::Invalid),
    pending_receipt_{}, pending_acceptance_{},
    pending_receipt_valid_(false) {}

AtomicV5OperationalBootRootOps::~AtomicV5OperationalBootRootOps() {
    clearPendingReceipt();
    clearPersistentState(decoded_state_);
}

void AtomicV5OperationalBootRootOps::invalidatePermit(
    V5ActiveWritePermit &permit
) {
    MigrationRuntimeEvidence empty_runtime;
    MigrationLifecycleAttestation empty_lifecycle;
    (void)authority_.issueActiveWritePermit(
        empty_runtime, empty_lifecycle, permit);
}

void AtomicV5OperationalBootRootOps::clearPendingReceipt() {
    pending_receipt_valid_ = false;
    CryptoProvider::secureZero(
        &pending_receipt_, sizeof(pending_receipt_));
    // A new authority proof supersedes a dropped token by serial.  The token's
    // destructor/next issue clears its own opaque value; no callback is safe.
}

#if defined(RANGELINK_NATIVE_TESTING)
bool AtomicV5OperationalBootRootOps::pendingReceiptClearedForTesting() const {
    const uint8_t *const bytes =
        reinterpret_cast<const uint8_t *>(&pending_receipt_);
    uint8_t aggregate = pending_receipt_valid_ ? UINT8_C(1) : UINT8_C(0);
    for (size_t index = 0; index < sizeof(pending_receipt_); ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate == 0;
}
#endif

V5OperationalBootStepStatus AtomicV5OperationalBootRootOps::mapAuthority(
    MigrationAuthorityStatus status
) const {
    if (status == MigrationAuthorityStatus::Ok) {
        return V5OperationalBootStepStatus::Ok;
    }
    if (status == MigrationAuthorityStatus::ResourceLimit) {
        return V5OperationalBootStepStatus::ResourceLimit;
    }
    if (status == MigrationAuthorityStatus::Quarantined ||
        status == MigrationAuthorityStatus::DivergentSlots ||
        status == MigrationAuthorityStatus::CommitJournalMismatch) {
        return V5OperationalBootStepStatus::Quarantined;
    }
    if (status == MigrationAuthorityStatus::IoFailure ||
        status == MigrationAuthorityStatus::ReadbackFailure) {
        return V5OperationalBootStepStatus::StorageFailure;
    }
    if (status == MigrationAuthorityStatus::EvidenceMismatch ||
        status == MigrationAuthorityStatus::CapsuleMismatch ||
        status == MigrationAuthorityStatus::SourceMismatch) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }
    return V5OperationalBootStepStatus::RecoveryRequired;
}

V5OperationalBootStepStatus AtomicV5OperationalBootRootOps::mapJournal(
    OtaJournalStatus status
) const {
    if (status == OtaJournalStatus::Ok) {
        return V5OperationalBootStepStatus::Ok;
    }
    if (status == OtaJournalStatus::ResourceLimit) {
        return V5OperationalBootStepStatus::ResourceLimit;
    }
    if (status == OtaJournalStatus::Quarantined ||
        status == OtaJournalStatus::DivergentSlots ||
        status == OtaJournalStatus::ImpossibleHistory) {
        return V5OperationalBootStepStatus::Quarantined;
    }
    if (status == OtaJournalStatus::IoFailure ||
        status == OtaJournalStatus::ReadbackFailure) {
        return V5OperationalBootStepStatus::StorageFailure;
    }
    if (status == OtaJournalStatus::ReceiptProofMismatch ||
        status == OtaJournalStatus::ReceiptAcknowledgementMismatch) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }
    return V5OperationalBootStepStatus::RecoveryRequired;
}

V5OperationalBootStepStatus AtomicV5OperationalBootRootOps::mapCapsule(
    V5CapsuleStatus status
) const {
    if (status == V5CapsuleStatus::Ok) {
        return V5OperationalBootStepStatus::Ok;
    }
    if (status == V5CapsuleStatus::ResourceLimit) {
        return V5OperationalBootStepStatus::ResourceLimit;
    }
    if (status == V5CapsuleStatus::DivergentSlots ||
        status == V5CapsuleStatus::Quarantined) {
        return V5OperationalBootStepStatus::Quarantined;
    }
    if (status == V5CapsuleStatus::IoFailure ||
        status == V5CapsuleStatus::ReadbackFailure) {
        return V5OperationalBootStepStatus::StorageFailure;
    }
    return V5OperationalBootStepStatus::EvidenceMismatch;
}

V5OperationalBootStepStatus AtomicV5OperationalBootRootOps::mapLifecycle(
    MigrationLifecycleStatus status
) const {
    if (status == MigrationLifecycleStatus::Ok) {
        return V5OperationalBootStepStatus::Ok;
    }
    if (status == MigrationLifecycleStatus::Quarantined ||
        status == MigrationLifecycleStatus::DivergentSlots) {
        return V5OperationalBootStepStatus::Quarantined;
    }
    if (status == MigrationLifecycleStatus::IoFailure ||
        status == MigrationLifecycleStatus::ReadbackFailure) {
        return V5OperationalBootStepStatus::StorageFailure;
    }
    if (status == MigrationLifecycleStatus::LifecycleMismatch) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }
    return V5OperationalBootStepStatus::RecoveryRequired;
}

V5OperationalBootStepStatus AtomicV5OperationalBootRootOps::loadRoots(
    const V5OperationalBootContext &context,
    bool require_legacy_source
) {
    clearPendingReceipt();
    clearPersistentState(decoded_state_);
    CryptoProvider::secureZero(
        &authority_record_, sizeof(authority_record_));
    CryptoProvider::secureZero(
        &authority_metadata_, sizeof(authority_metadata_));
    initializeOtaJournalNone(ota_record_);
    CryptoProvider::secureZero(
        &capsule_metadata_, sizeof(capsule_metadata_));
    authority_status_ = MigrationAuthorityStatus::NotLoaded;
    journal_status_ = OtaJournalStatus::NotLoaded;
    capsule_status_ = V5CapsuleStatus::NotLoaded;
    lifecycle_status_ = MigrationLifecycleStatus::NotLoaded;

    if (workspace_ == nullptr ||
        workspace_capacity_ < kV5CapsuleMaximumBytes ||
        context.fresh_observation == nullptr ||
        context.observation_sequence == 0) {
        return workspace_ == nullptr ||
                workspace_capacity_ < kV5CapsuleMaximumBytes
            ? V5OperationalBootStepStatus::ResourceLimit
            : V5OperationalBootStepStatus::InvalidArgument;
    }
    if (require_legacy_source &&
        (context.frozen_legacy_source.data == nullptr ||
         context.frozen_legacy_source.length == 0 ||
         context.frozen_legacy_source.length >
             kPersistentImageMaximumBytes ||
         rangesOverlap(context.frozen_legacy_source.data,
                       context.frozen_legacy_source.length,
                       workspace_, workspace_capacity_))) {
        return V5OperationalBootStepStatus::InvalidArgument;
    }

    authority_status_ = authority_.load(
        authority_blobs_, authority_journal_, workspace_,
        workspace_capacity_, authority_record_, authority_metadata_);
    if (authority_status_ != MigrationAuthorityStatus::Ok) {
        return mapAuthority(authority_status_);
    }
    journal_status_ = ota_journal_.load(
        ota_blobs_, ota_record_);
    if (journal_status_ != OtaJournalStatus::Ok) {
        return mapJournal(journal_status_);
    }
    if (!v5OperationalJournalRootExact(
            authority_record_, ota_record_, ota_journal_.hasActiveSlot(),
            ota_journal_.recoveredFromCorruptPeer())) {
        return V5OperationalBootStepStatus::RecoveryRequired;
    }
    capsule_status_ = capsules_.loadReferenced(
        capsule_blobs_, authority_record_.capsule, workspace_,
        workspace_capacity_, decoded_state_, capsule_metadata_);
    if (capsule_status_ != V5CapsuleStatus::Ok) {
        return mapCapsule(capsule_status_);
    }
    lifecycle_status_ = lifecycle_.load(
        lifecycle_blobs_, authority_record_.board_id);
    if (lifecycle_status_ != MigrationLifecycleStatus::Ok) {
        return mapLifecycle(lifecycle_status_);
    }
    if (!lifecycle_.bindAuthorityStorage(
            authority_blobs_, authority_journal_, workspace_,
            workspace_capacity_)) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }
    MigrationLifecycleAttestation lifecycle_attestation;
    authority_status_ = authority_.issueLifecycleAttestation(
        lifecycle_, lifecycle_attestation);
    if (authority_status_ != MigrationAuthorityStatus::Ok ||
        lifecycle_.state() != MigrationLifecycleState::LegacyForbidden) {
        return authority_status_ == MigrationAuthorityStatus::Ok
            ? V5OperationalBootStepStatus::EvidenceMismatch
            : mapAuthority(authority_status_);
    }
    return V5OperationalBootStepStatus::Ok;
}

V5OperationalBootCheckpoint
AtomicV5OperationalBootRootOps::classifyCheckpoint() const {
    if (authority_.quarantined() || ota_journal_.quarantined() ||
        capsules_.quarantined() || lifecycle_.quarantined()) {
        return V5OperationalBootCheckpoint::Quarantined;
    }
    if (authority_record_.phase == MigrationPhase::CutoverArmed &&
        authority_.bothSlotsAtLeastArmed() &&
        ota_record_.phase == OtaJournalPhase::Confirmed &&
        ota_record_.transaction.kind ==
            OtaTransactionKind::RescueToOperational) {
        return V5OperationalBootCheckpoint::CutoverArmedConfirmed;
    }
    if (authority_record_.phase == MigrationPhase::Active &&
        ota_record_.phase == OtaJournalPhase::Confirmed &&
        ota_record_.transaction.kind ==
            OtaTransactionKind::RescueToOperational) {
        return V5OperationalBootCheckpoint::ActiveConfirmedPendingConsume;
    }
    if (authority_record_.phase == MigrationPhase::Active &&
        logicalNone(ota_record_)) {
        return V5OperationalBootCheckpoint::ActiveLogicalNone;
    }
    if (authority_record_.phase == MigrationPhase::Active &&
        ota_record_.transaction.kind ==
            OtaTransactionKind::OperationalUpdate) {
        return V5OperationalBootCheckpoint::ActiveForwardTransaction;
    }
    return V5OperationalBootCheckpoint::RecoveryRequired;
}

V5OperationalBootInspection AtomicV5OperationalBootRootOps::inspect(
    const V5OperationalBootContext &context,
    V5ActiveWritePermit &permit
) {
    invalidatePermit(permit);
    checkpoint_ = V5OperationalBootCheckpoint::Invalid;
    const V5OperationalBootStepStatus loaded = loadRoots(context, false);
    if (loaded == V5OperationalBootStepStatus::Ok) {
        checkpoint_ = classifyCheckpoint();
    } else if (loaded == V5OperationalBootStepStatus::Quarantined) {
        checkpoint_ = V5OperationalBootCheckpoint::Quarantined;
    } else {
        checkpoint_ = V5OperationalBootCheckpoint::RecoveryRequired;
    }
    V5OperationalForwardRollbackDecision forward = forwardDecision(
        V5OperationalForwardRollbackState::NotApplicable,
        OtaReconcileAction::Quarantine,
        OtaReconcileReason::ObservationIncomplete);
    if (loaded == V5OperationalBootStepStatus::Ok &&
        checkpoint_ ==
            V5OperationalBootCheckpoint::ActiveForwardTransaction) {
        forward = evaluateV5OperationalForwardRollback(
            authority_record_, ota_record_, *context.fresh_observation);
    }
    V5OperationalBootStepStatus result_status = loaded;
    if (loaded == V5OperationalBootStepStatus::Ok &&
        checkpoint_ == V5OperationalBootCheckpoint::RecoveryRequired) {
        result_status = V5OperationalBootStepStatus::RecoveryRequired;
    } else if (loaded == V5OperationalBootStepStatus::Ok &&
               checkpoint_ == V5OperationalBootCheckpoint::Quarantined) {
        result_status = V5OperationalBootStepStatus::Quarantined;
    } else if (loaded == V5OperationalBootStepStatus::Ok &&
               checkpoint_ == V5OperationalBootCheckpoint::
                   ActiveForwardTransaction &&
               forward.state ==
                   V5OperationalForwardRollbackState::Quarantined) {
        result_status = V5OperationalBootStepStatus::Quarantined;
        checkpoint_ = V5OperationalBootCheckpoint::Quarantined;
    }
    const V5OperationalBootInspection inspection = {
        checkpoint_, result_status, authority_status_, journal_status_,
        capsule_status_, lifecycle_status_, forward,
    };
    return inspection;
}

V5OperationalBootStepStatus
AtomicV5OperationalBootRootOps::commitOrVerifyActive(
    const V5OperationalBootContext &context
) {
    const V5OperationalBootStepStatus loaded = loadRoots(context, true);
    if (loaded != V5OperationalBootStepStatus::Ok) return loaded;
    checkpoint_ = classifyCheckpoint();
    if (checkpoint_ != V5OperationalBootCheckpoint::CutoverArmedConfirmed &&
        checkpoint_ != V5OperationalBootCheckpoint::
            ActiveConfirmedPendingConsume) {
        return V5OperationalBootStepStatus::RecoveryRequired;
    }
    if (!live_roots_.verifyActivationCandidate(
            authority_record_, ota_record_, *context.fresh_observation)) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }

    // The receipt must survive the authority-acceptance/OTA-consume boundary,
    // so use the already owner-scoped pending slot as bounded scratch rather
    // than retaining a second 464-byte stack copy.  Keep it invalid until all
    // durable authority checks succeed and scrub it on every return or native
    // power-cut exception.
    clearPendingReceipt();
    struct PendingReceiptClearGuard final {
        OtaTerminalReceipt &receipt;
        bool &valid;
        bool armed;

        ~PendingReceiptClearGuard() {
            if (!armed) return;
            valid = false;
            CryptoProvider::secureZero(&receipt, sizeof(receipt));
        }

        void release() { armed = false; }
    } pending_receipt_clear{
        pending_receipt_, pending_receipt_valid_, true};
    if (!makeOtaTerminalReceipt(
            ota_record_, *context.fresh_observation, pending_receipt_)) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }
    VerifiedOtaTerminalReceipt verified;
    OtaJournalStatus journal_status =
        ota_journal_.makeVerifiedTerminalReceipt(
            ota_blobs_, ota_record_, *context.fresh_observation,
            context.observation_sequence, verified);
    if (journal_status != OtaJournalStatus::Ok) {
        return mapJournal(journal_status);
    }
    V5LoadedCapsuleEvidence capsule_evidence;
    const V5CapsuleStatus capsule_status = capsules_.issueLoadedEvidence(
        capsule_blobs_, workspace_, workspace_capacity_, capsule_evidence);
    if (capsule_status != V5CapsuleStatus::Ok) {
        return mapCapsule(capsule_status);
    }
    MigrationAuthorityMetadata next_metadata = {};
    const MigrationAuthorityStatus authority_status =
        authority_.issueOtaDurableAuthorityAcceptance(
            authority_blobs_, authority_journal_,
            MigrationReceiptKind::Primary,
            OtaAuthorityAcceptancePurpose::ConsumeTerminalReceipt,
            verified, &capsule_evidence,
            context.frozen_legacy_source.data,
            context.frozen_legacy_source.length,
            workspace_, workspace_capacity_, next_metadata,
            pending_acceptance_);
    if (authority_status != MigrationAuthorityStatus::Ok ||
        next_metadata.phase != MigrationPhase::Active ||
        !pending_acceptance_.valid()) {
        return authority_status == MigrationAuthorityStatus::Ok
            ? V5OperationalBootStepStatus::EvidenceMismatch
            : mapAuthority(authority_status);
    }
    authority_metadata_ = next_metadata;
    checkpoint_ =
        V5OperationalBootCheckpoint::ActiveConfirmedPendingConsume;
    pending_receipt_valid_ = true;
    pending_receipt_clear.release();
    return V5OperationalBootStepStatus::Ok;
}

V5OperationalBootStepStatus
AtomicV5OperationalBootRootOps::consumeConfirmedTerminal() {
    if (!pending_receipt_valid_ || !pending_acceptance_.valid() ||
        checkpoint_ != V5OperationalBootCheckpoint::
            ActiveConfirmedPendingConsume) {
        clearPendingReceipt();
        return V5OperationalBootStepStatus::RecoveryRequired;
    }
    const OtaJournalStatus status = ota_journal_.consumeTerminalReceipt(
        ota_blobs_, ota_record_, pending_receipt_, pending_acceptance_);
    clearPendingReceipt();
    if (status != OtaJournalStatus::Ok) return mapJournal(status);
    if (!logicalNone(ota_record_)) {
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }
    checkpoint_ = V5OperationalBootCheckpoint::ActiveLogicalNone;
    return V5OperationalBootStepStatus::Ok;
}

V5OperationalBootStepStatus
AtomicV5OperationalBootRootOps::verifyLiveRootsAndIssuePermit(
    const V5OperationalBootContext &context,
    V5ActiveWritePermit &permit
) {
    invalidatePermit(permit);
    const V5OperationalBootStepStatus loaded = loadRoots(context, false);
    if (loaded != V5OperationalBootStepStatus::Ok) return loaded;
    checkpoint_ = classifyCheckpoint();
    if (checkpoint_ != V5OperationalBootCheckpoint::ActiveLogicalNone ||
        authority_record_.phase != MigrationPhase::Active ||
        !logicalNone(ota_record_)) {
        return V5OperationalBootStepStatus::RecoveryRequired;
    }
    if (!live_roots_.verifyActiveLiveRoots(
            authority_record_, authority_metadata_, capsule_metadata_,
            authority_record_.capsule.slot, decoded_state_, ota_record_,
            *context.fresh_observation)) {
        clearPersistentState(decoded_state_);
        return V5OperationalBootStepStatus::EvidenceMismatch;
    }

    V5LoadedCapsuleEvidence capsule_evidence;
    V5CapsuleStatus capsule_status = capsules_.issueLoadedEvidence(
        capsule_blobs_, workspace_, workspace_capacity_, capsule_evidence);
    if (capsule_status != V5CapsuleStatus::Ok) {
        clearPersistentState(decoded_state_);
        return mapCapsule(capsule_status);
    }
    MigrationRuntimeEvidence runtime_evidence;
    MigrationAuthorityStatus authority_status =
        authority_.verifyRuntimeEvidence(
            migration_evidence_, capsule_evidence, workspace_,
            workspace_capacity_, runtime_evidence);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        clearPersistentState(decoded_state_);
        return mapAuthority(authority_status);
    }
    MigrationLifecycleAttestation lifecycle_attestation;
    authority_status = authority_.issueLifecycleAttestation(
        lifecycle_, lifecycle_attestation);
    if (authority_status != MigrationAuthorityStatus::Ok) {
        clearPersistentState(decoded_state_);
        return mapAuthority(authority_status);
    }
    authority_status = authority_.issueActiveWritePermit(
        runtime_evidence, lifecycle_attestation, permit);
    if (authority_status != MigrationAuthorityStatus::Ok || !permit.valid()) {
        clearPersistentState(decoded_state_);
        return authority_status == MigrationAuthorityStatus::Ok
            ? V5OperationalBootStepStatus::EvidenceMismatch
            : mapAuthority(authority_status);
    }
    return V5OperationalBootStepStatus::Ok;
}

bool AtomicV5OperationalBootRootOps::activePermitReady(
    const V5ActiveWritePermit &permit
) const {
    return permit.valid();
}
#endif

} // namespace production
} // namespace rangelink
