#include "rangelink_production/ota_reconciliation.h"

#include <string.h>

namespace rangelink {
namespace production {

bool v5MaintenanceProtectedRootAccessAllowed(
    V5MaintenanceProtectedRootAccess access
) {
    return access == V5MaintenanceProtectedRootAccess::Observe;
}

namespace {

bool bytesEqual(const uint8_t *left, const uint8_t *right, size_t length) {
    if (left == nullptr || right == nullptr) return false;
    uint8_t difference = 0;
    for (size_t index = 0; index < length; ++index) {
        difference |= static_cast<uint8_t>(left[index] ^ right[index]);
    }
    return difference == 0;
}

bool bytesAreZero(const uint8_t *bytes, size_t length) {
    if (bytes == nullptr) return false;
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
    return aggregate == 0;
}

bool capabilityEqual(
    const OtaImageCapabilityBinding &left,
    const OtaImageCapabilityBinding &right
) {
    return bytesEqual(left.product_id, right.product_id,
                      sizeof(left.product_id)) &&
        left.role == right.role && left.reader_abi == right.reader_abi &&
        left.writer_schema == right.writer_schema &&
        left.readable_schema_mask == right.readable_schema_mask &&
        left.journal_abi == right.journal_abi &&
        left.authority_abi == right.authority_abi &&
        left.feature_mask == right.feature_mask &&
        left.verified_image_length == right.verified_image_length;
}

bool normalRuntimeRole(OtaImageRole role) {
    return role == OtaImageRole::CompatibilityOperational ||
        role == OtaImageRole::V5Operational;
}

bool normalSourceState(OtaPlatformImageState state) {
    return state == OtaPlatformImageState::Valid ||
        state == OtaPlatformImageState::Undefined;
}

bool rollbackTerminal(OtaPlatformImageState state) {
    return state == OtaPlatformImageState::Invalid ||
        state == OtaPlatformImageState::Aborted;
}

bool preselectionTargetState(OtaPlatformImageState state) {
    return state == OtaPlatformImageState::Valid ||
        state == OtaPlatformImageState::Invalid ||
        state == OtaPlatformImageState::Aborted ||
        state == OtaPlatformImageState::Undefined;
}

bool knownJournalPhase(OtaJournalPhase phase) {
    switch (phase) {
        case OtaJournalPhase::None:
        case OtaJournalPhase::ImageVerified:
        case OtaJournalPhase::BootSelected:
        case OtaJournalPhase::RunningPending:
        case OtaJournalPhase::HealthPassed:
        case OtaJournalPhase::Confirmed:
        case OtaJournalPhase::RescueReturnPrepared:
        case OtaJournalPhase::RescueParked:
        case OtaJournalPhase::RescueMaintenance:
        case OtaJournalPhase::RescueRecoveryMaintenance:
        case OtaJournalPhase::RescueReturnRecoveryMaintenance:
        case OtaJournalPhase::TargetWriteIntent:
        case OtaJournalPhase::RescueValidationTargetWriteIntent:
            return true;
    }
    return false;
}

// These phases prove that target selection may already have happened.  Keep
// this semantic rather than ordinal: TargetWriteIntent is append-only value 11
// but is deliberately earlier than ImageVerified in the state machine.
bool phaseMayHaveSelectedTarget(OtaJournalPhase phase) {
    switch (phase) {
        case OtaJournalPhase::BootSelected:
        case OtaJournalPhase::RunningPending:
        case OtaJournalPhase::HealthPassed:
        case OtaJournalPhase::Confirmed:
        case OtaJournalPhase::RescueReturnPrepared:
        case OtaJournalPhase::RescueParked:
        case OtaJournalPhase::RescueMaintenance:
        case OtaJournalPhase::RescueRecoveryMaintenance:
        case OtaJournalPhase::RescueReturnRecoveryMaintenance:
            return true;
        case OtaJournalPhase::None:
        case OtaJournalPhase::ImageVerified:
        case OtaJournalPhase::TargetWriteIntent:
        case OtaJournalPhase::RescueValidationTargetWriteIntent:
            return false;
    }
    return false;
}

bool observationEnumsValid(const OtaBootObservation &observation) {
    return static_cast<uint8_t>(observation.status) <=
            static_cast<uint8_t>(OtaObservationStatus::ResourceFailure) &&
        static_cast<uint8_t>(observation.journal_quality) <=
            static_cast<uint8_t>(OtaJournalQuality::RecoveredCorruptPeer) &&
        static_cast<uint8_t>(observation.running_state) <=
            static_cast<uint8_t>(OtaPlatformImageState::Undefined) &&
        static_cast<uint8_t>(observation.running_image.state) <=
            static_cast<uint8_t>(OtaPlatformImageState::Undefined) &&
        static_cast<uint8_t>(observation.source.state) <=
            static_cast<uint8_t>(OtaPlatformImageState::Undefined) &&
        static_cast<uint8_t>(observation.target.state) <=
            static_cast<uint8_t>(OtaPlatformImageState::Undefined) &&
        static_cast<uint8_t>(observation.running_image.evidence_status) <=
            static_cast<uint8_t>(OtaImageEvidenceStatus::InvalidMetadata) &&
        static_cast<uint8_t>(observation.source.evidence_status) <=
            static_cast<uint8_t>(OtaImageEvidenceStatus::InvalidMetadata) &&
        static_cast<uint8_t>(observation.target.evidence_status) <=
            static_cast<uint8_t>(OtaImageEvidenceStatus::InvalidMetadata) &&
        static_cast<uint8_t>(observation.protected_state.status) <=
            static_cast<uint8_t>(OtaProtectedStateStatus::Quarantined) &&
        static_cast<uint8_t>(observation.hardware_secure_floor_status) <=
            static_cast<uint8_t>(
                OtaHardwareSecureFloorStatus::ReadFailure) &&
        static_cast<uint8_t>(observation.selection_lease.status) <=
            static_cast<uint8_t>(
                OtaSelectionLeaseStatus::ArmedForCurrentBoot) &&
        static_cast<uint8_t>(observation.selection_lease.purpose) <=
            static_cast<uint8_t>(OtaSelectionLeasePurpose::ReturnToSource) &&
        static_cast<uint8_t>(observation.local_health) <=
            static_cast<uint8_t>(OtaLocalHealth::Failed);
}

bool observedImageMatches(
    const OtaObservedImage &observed,
    const OtaPartitionIdentity &partition,
    uint32_t image_size,
    const uint8_t image_digest[32]
) {
    return observed.evidence_status == OtaImageEvidenceStatus::Verified &&
        otaPartitionIdentityEqual(observed.partition, partition) &&
        observed.image_size == image_size &&
        bytesEqual(observed.image_digest, image_digest, 32);
}

bool observedCapabilityMatches(
    const OtaJournalRecord &journal,
    const OtaObservedImage &observed,
    const OtaImageCapabilityBinding &expected
) {
    if (!otaImageCapabilityBindingValid(observed.capability) ||
        observed.capability.verified_image_length != observed.image_size) {
        return false;
    }
    if (journal.schema_version == kOtaJournalLegacySchemaVersion) {
        // Schema 1 did not persist descriptor fields. It can never resume a
        // rescue path; fresh normal-role evidence is the only safe terminal or
        // rollback-only interpretation.
        return normalRuntimeRole(observed.capability.role);
    }
    return capabilityEqual(observed.capability, expected);
}

bool sourceMatches(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    return observedImageMatches(
        observation.source,
        journal.transaction.source_partition,
        journal.transaction.source_image_size,
        journal.transaction.source_image_digest) &&
        observation.source.software_version ==
            journal.transaction.source_software_version &&
        observation.source.secure_version >=
            journal.transaction.source_minimum_secure_version &&
        (journal.schema_version == kOtaJournalLegacySchemaVersion ||
         observation.source.secure_version ==
            journal.transaction.source_secure_version) &&
        observedCapabilityMatches(
            journal, observation.source,
            journal.transaction.source_capability);
}

bool targetMatches(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    return observedImageMatches(
        observation.target,
        journal.transaction.target_partition,
        journal.transaction.target_image_size,
        journal.transaction.target_image_digest) &&
        observation.target.software_version ==
            journal.transaction.target_software_version &&
        observation.target.secure_version ==
            journal.transaction.target_secure_version &&
        observedCapabilityMatches(
            journal, observation.target,
            journal.transaction.target_capability);
}

bool capabilityIsZero(const OtaImageCapabilityBinding &capability) {
    return bytesAreZero(capability.product_id,
                        sizeof(capability.product_id)) &&
        capability.role == static_cast<OtaImageRole>(0) &&
        capability.reader_abi == 0 && capability.writer_schema == 0 &&
        capability.readable_schema_mask == 0 &&
        capability.journal_abi == 0 && capability.authority_abi == 0 &&
        capability.feature_mask == 0 &&
        capability.verified_image_length == 0;
}

// Phase-specific DisposablePreWriteTarget evidence identifies only the
// canonical inactive partition and its fresh platform state. All image and
// capability identity is deliberately zero so stale/full/partial target bytes
// can never become receipt, ImageVerified, or selection authority.
bool targetExplicitlyDisposable(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    const OtaObservedImage &target = observation.target;
    const bool state_allowed =
        (journal.phase == OtaJournalPhase::TargetWriteIntent ||
         journal.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent)
            ? (target.state == OtaPlatformImageState::Valid ||
               target.state == OtaPlatformImageState::Undefined ||
               target.state == OtaPlatformImageState::Invalid ||
               target.state == OtaPlatformImageState::Aborted)
            : journal.phase == OtaJournalPhase::RescueRecoveryMaintenance
                ? (target.state == OtaPlatformImageState::Invalid ||
                   target.state == OtaPlatformImageState::Aborted)
                : false;
    return target.evidence_status == OtaImageEvidenceStatus::Unavailable &&
        otaPartitionIdentityEqual(target.partition,
                                  journal.transaction.target_partition) &&
        state_allowed &&
        target.image_size == 0 && target.software_version == 0 &&
        target.secure_version == 0 &&
        bytesAreZero(target.image_digest, sizeof(target.image_digest)) &&
        capabilityIsZero(target.capability);
}

bool runningIs(
    const OtaBootObservation &observation,
    const OtaPartitionIdentity &partition
) {
    return otaPartitionIdentityEqual(observation.running_partition, partition);
}

bool bootIs(
    const OtaBootObservation &observation,
    const OtaPartitionIdentity &partition
) {
    return otaPartitionIdentityEqual(observation.boot_partition, partition);
}

OtaReconcileDecision decision(
    OtaReconcileAction action,
    OtaReconcileReason reason = OtaReconcileReason::Consistent
) {
    const OtaReconcileDecision result = {action, reason};
    return result;
}

bool rollbackIsSafe(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
);

OtaReconcileDecision failClosed(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaReconcileReason reason
) {
    // Rollback is destructive and is therefore not the generic response to a
    // PENDING_VERIFY label.  It is allowed only when the complete observation
    // proves the exact recorded source/root as a safe rollback base.
    return rollbackIsSafe(journal, observation)
        ? decision(OtaReconcileAction::RollbackRunningImage, reason)
        : decision(OtaReconcileAction::Quarantine, reason);
}

bool runningStateConsistent(const OtaBootObservation &observation) {
    if (observation.running_image.evidence_status !=
            OtaImageEvidenceStatus::Verified ||
        !otaPartitionIdentityEqual(
            observation.running_image.partition,
            observation.running_partition) ||
        observation.running_image.state != observation.running_state) {
        return false;
    }
    if (otaPartitionIdentityEqual(
            observation.running_partition, observation.source.partition)) {
        return observation.source.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            observation.running_state == observation.source.state &&
            observation.running_image.image_size ==
                observation.source.image_size &&
            observation.running_image.software_version ==
                observation.source.software_version &&
            observation.running_image.secure_version ==
                observation.source.secure_version &&
            capabilityEqual(observation.running_image.capability,
                            observation.source.capability) &&
            bytesEqual(observation.running_image.image_digest,
                       observation.source.image_digest,
                       sizeof(observation.running_image.image_digest));
    }
    if (otaPartitionIdentityEqual(
            observation.running_partition, observation.target.partition)) {
        return observation.target.evidence_status ==
                OtaImageEvidenceStatus::Verified &&
            observation.running_state == observation.target.state &&
            observation.running_image.image_size ==
                observation.target.image_size &&
            observation.running_image.software_version ==
                observation.target.software_version &&
            observation.running_image.secure_version ==
                observation.target.secure_version &&
            capabilityEqual(observation.running_image.capability,
                            observation.target.capability) &&
            bytesEqual(observation.running_image.image_digest,
                       observation.target.image_digest,
                       sizeof(observation.running_image.image_digest));
    }
    return false;
}

bool rollbackObserved(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    return sourceMatches(journal, observation) &&
        observation.target.evidence_status !=
            OtaImageEvidenceStatus::Unavailable &&
        otaPartitionIdentityEqual(
            observation.target.partition,
            journal.transaction.target_partition) &&
        runningIs(observation, journal.transaction.source_partition) &&
        bootIs(observation, journal.transaction.source_partition) &&
        normalSourceState(observation.running_state) &&
        rollbackTerminal(observation.target.state);
}

enum class ProtectedStateRelation : uint8_t {
    Source = 0,
    FinalizedTarget,
    Mismatch,
};

bool pendingStateEmpty(const OtaObservedProtectedState &state) {
    return !state.ota_pending_confirmation &&
        state.ota_pending_partition == OtaImageSlot::Ota0 &&
        state.ota_pending_software_version == 0 &&
        state.ota_pending_secure_version == 0 &&
        bytesAreZero(state.ota_pending_image_digest,
                     sizeof(state.ota_pending_image_digest));
}

ProtectedStateRelation protectedStateRelation(
    const OtaJournalRecord &journal,
    const OtaObservedProtectedState &state
) {
    if (state.status != OtaProtectedStateStatus::Loaded) {
        return ProtectedStateRelation::Mismatch;
    }
    if (!state.board_identity_provisioned ||
        !bytesEqual(state.board_id, journal.transaction.board_id,
                    sizeof(state.board_id))) {
        return ProtectedStateRelation::Mismatch;
    }
    const bool source_root =
        state.active_generation ==
            journal.transaction.persistent_state_generation &&
        bytesEqual(state.active_digest,
                   journal.transaction.persistent_state_digest,
                   sizeof(state.active_digest)) &&
        state.installed_software_version ==
            journal.transaction.persistent_state_installed_software_version &&
        state.minimum_secure_version ==
            journal.transaction.source_minimum_secure_version &&
        pendingStateEmpty(state);
    if (source_root) return ProtectedStateRelation::Source;

    const bool transaction_promotes_root =
        journal.schema_version == kOtaJournalLegacySchemaVersion ||
        journal.transaction.kind == OtaTransactionKind::OperationalUpdate ||
        journal.transaction.kind == OtaTransactionKind::CompatibilityUpdate;
    const bool exact_target_root = transaction_promotes_root &&
        pendingStateEmpty(state) &&
        journal.transaction.persistent_state_generation != UINT64_MAX &&
        state.active_generation ==
            journal.transaction.persistent_state_generation + 1U &&
        bytesEqual(state.active_digest,
                   journal.transaction.target_persistent_state_digest,
                   sizeof(state.active_digest)) &&
        state.installed_software_version ==
            journal.transaction.target_software_version &&
        state.minimum_secure_version ==
            journal.transaction.target_secure_version;
    return exact_target_root
        ? ProtectedStateRelation::FinalizedTarget
        : ProtectedStateRelation::Mismatch;
}

bool canonicalPartitionsValid(const OtaBootObservation &observation) {
    const OtaPartitionIdentity &ota0 = observation.canonical_ota0;
    const OtaPartitionIdentity &ota1 = observation.canonical_ota1;
    if (ota0.slot != OtaImageSlot::Ota0 ||
        ota1.slot != OtaImageSlot::Ota1 ||
        ota0.address == 0 || ota1.address == 0 ||
        ota0.size == 0 || ota1.size == 0) {
        return false;
    }
    const uint64_t ota0_end = static_cast<uint64_t>(ota0.address) + ota0.size;
    const uint64_t ota1_end = static_cast<uint64_t>(ota1.address) + ota1.size;
    return ota0_end <= (UINT64_C(1) << 32U) &&
        ota1_end <= (UINT64_C(1) << 32U) &&
        (ota0_end <= ota1.address || ota1_end <= ota0.address);
}

bool partitionIsCanonical(
    const OtaPartitionIdentity &partition,
    const OtaBootObservation &observation
) {
    return otaPartitionIdentityEqual(
            partition, observation.canonical_ota0) ||
        otaPartitionIdentityEqual(partition, observation.canonical_ota1);
}

bool journalPartitionsAreCanonical(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    return (otaPartitionIdentityEqual(
                journal.transaction.source_partition,
                observation.canonical_ota0) &&
            otaPartitionIdentityEqual(
                journal.transaction.target_partition,
                observation.canonical_ota1)) ||
        (otaPartitionIdentityEqual(
                journal.transaction.source_partition,
                observation.canonical_ota1) &&
         otaPartitionIdentityEqual(
                journal.transaction.target_partition,
                observation.canonical_ota0));
}

bool idleProtectedStateValid(const OtaObservedProtectedState &state) {
    return state.status == OtaProtectedStateStatus::Loaded &&
        state.board_identity_provisioned &&
        !bytesAreZero(state.board_id, sizeof(state.board_id)) &&
        state.active_generation != 0 &&
        !bytesAreZero(state.active_digest, sizeof(state.active_digest)) &&
        state.installed_software_version != 0 &&
        pendingStateEmpty(state);
}

bool idleRunningImageValid(const OtaBootObservation &observation) {
    return observation.running_image.evidence_status ==
            OtaImageEvidenceStatus::Verified &&
        otaPartitionIdentityEqual(observation.running_image.partition,
                                  observation.running_partition) &&
        observation.running_image.state == observation.running_state &&
        observation.running_image.image_size != 0 &&
        !bytesAreZero(observation.running_image.image_digest,
                      sizeof(observation.running_image.image_digest)) &&
        otaImageCapabilityBindingValid(
            observation.running_image.capability) &&
        normalRuntimeRole(observation.running_image.capability.role) &&
        observation.running_image.capability.verified_image_length ==
            observation.running_image.image_size &&
        observation.running_image.software_version ==
            observation.protected_state.installed_software_version &&
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete &&
        observation.hardware_secure_floor != 0 &&
        observation.running_image.secure_version ==
            observation.hardware_secure_floor &&
        observation.running_image.secure_version >=
            observation.protected_state.minimum_secure_version;
}

bool hardwareFloorMatchesTransaction(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    if (observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        observation.hardware_secure_floor == 0 ||
        observation.running_image.evidence_status !=
            OtaImageEvidenceStatus::Verified ||
        observation.running_image.secure_version !=
            observation.hardware_secure_floor) {
        return false;
    }
    if (journal.schema_version == kOtaJournalLegacySchemaVersion) {
        if (observation.hardware_secure_floor <
                journal.transaction.source_minimum_secure_version) {
            return false;
        }
        return !otaPartitionIdentityEqual(
                   observation.running_partition,
                   journal.transaction.target_partition) ||
            observation.hardware_secure_floor ==
                journal.transaction.target_secure_version;
    }
    if (journal.schema_version != kOtaJournalSchemaVersion) return false;
    return observation.hardware_secure_floor ==
            journal.transaction.source_secure_version &&
        observation.hardware_secure_floor ==
            journal.transaction.target_secure_version;
}

bool selectionLeaseValid(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaSelectionLeasePurpose purpose,
    const OtaPartitionIdentity &destination
) {
    const OtaSelectionLease &lease = observation.selection_lease;
    return lease.status ==
            OtaSelectionLeaseStatus::ArmedForCurrentBoot &&
        lease.purpose == purpose &&
        observation.current_boot_session_nonce != 0 &&
        lease.boot_session_nonce == observation.current_boot_session_nonce &&
        lease.journal_generation == journal.generation &&
        bytesEqual(lease.transaction_digest,
                   journal.transaction.transaction_digest,
                   sizeof(lease.transaction_digest)) &&
        otaPartitionIdentityEqual(
            lease.destination_partition, destination);
}

bool rollbackIsSafe(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    if (!observationEnumsValid(observation) ||
        observation.status != OtaObservationStatus::Complete ||
        observation.current_boot_session_nonce == 0 ||
        validateOtaJournalRecord(journal) != OtaJournalStatus::Ok ||
        journal.phase == OtaJournalPhase::None ||
        journal.phase == OtaJournalPhase::Confirmed ||
        journal.phase == OtaJournalPhase::TargetWriteIntent ||
        journal.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent ||
        !hardwareFloorMatchesTransaction(journal, observation) ||
        !canonicalPartitionsValid(observation) ||
        !journalPartitionsAreCanonical(journal, observation) ||
        !sourceMatches(journal, observation) ||
        !normalSourceState(observation.source.state) ||
        protectedStateRelation(journal, observation.protected_state) !=
            ProtectedStateRelation::Source) {
        return false;
    }
    return observation.running_state ==
            OtaPlatformImageState::PendingVerify &&
        observation.target.state == OtaPlatformImageState::PendingVerify &&
        runningIs(observation, journal.transaction.target_partition) &&
        bootIs(observation, journal.transaction.target_partition) &&
        otaPartitionIdentityEqual(observation.running_image.partition,
                                  journal.transaction.target_partition) &&
        observation.running_image.state ==
            OtaPlatformImageState::PendingVerify &&
        otaPartitionIdentityEqual(observation.target.partition,
                                  journal.transaction.target_partition);
}

} // namespace

namespace {

OtaReconcileDecision reconcileOtaBootWithoutQualityGate(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    if (!observationEnumsValid(observation) ||
        observation.status != OtaObservationStatus::Complete ||
        observation.current_boot_session_nonce == 0) {
        return failClosed(
            journal, observation, OtaReconcileReason::ObservationIncomplete);
    }
    if (validateOtaJournalRecord(journal) != OtaJournalStatus::Ok) {
        return failClosed(
            journal, observation, OtaReconcileReason::PlatformStateMismatch);
    }

    if (journal.phase == OtaJournalPhase::None) {
        if (observation.running_state == OtaPlatformImageState::PendingVerify) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::UntrackedPendingImage);
        }
        if (observation.hardware_secure_floor_status !=
                OtaHardwareSecureFloorStatus::Complete ||
            observation.hardware_secure_floor == 0 ||
            observation.running_image.secure_version !=
                observation.hardware_secure_floor) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::HardwareSecureFloorMismatch);
        }
        if (!otaPartitionIdentityEqual(
                observation.running_partition,
                observation.boot_partition) ||
            !canonicalPartitionsValid(observation) ||
            !partitionIsCanonical(
                observation.running_partition, observation) ||
            !idleProtectedStateValid(observation.protected_state) ||
            !idleRunningImageValid(observation)) {
            return failClosed(
                journal, observation, OtaReconcileReason::IdentityMismatch);
        }
        return normalSourceState(observation.running_state)
            ? decision(OtaReconcileAction::ContinueNormalBoot)
            : decision(OtaReconcileAction::Quarantine,
                       OtaReconcileReason::PlatformStateMismatch);
    }

    if (!knownJournalPhase(journal.phase)) {
        return failClosed(
            journal, observation, OtaReconcileReason::PlatformStateMismatch);
    }
    if (!canonicalPartitionsValid(observation) ||
        !journalPartitionsAreCanonical(journal, observation)) {
        return failClosed(
            journal, observation, OtaReconcileReason::IdentityMismatch);
    }
    if (!hardwareFloorMatchesTransaction(journal, observation)) {
        return decision(
            OtaReconcileAction::Quarantine,
            OtaReconcileReason::HardwareSecureFloorMismatch);
    }
    if (!runningStateConsistent(observation)) {
        return failClosed(
            journal, observation, OtaReconcileReason::PlatformStateMismatch);
    }

    const ProtectedStateRelation state_relation = protectedStateRelation(
        journal, observation.protected_state);
    const bool target_selection_lease_valid = selectionLeaseValid(
        journal, observation, OtaSelectionLeasePurpose::SelectTarget,
        journal.transaction.target_partition);
    const bool source_return_lease_valid = selectionLeaseValid(
        journal, observation, OtaSelectionLeasePurpose::ReturnToSource,
        journal.transaction.source_partition);

    if (journal.schema_version == kOtaJournalLegacySchemaVersion &&
        journal.phase != OtaJournalPhase::Confirmed) {
        if (phaseMayHaveSelectedTarget(journal.phase) &&
            !target_selection_lease_valid &&
            rollbackObserved(journal, observation) &&
            state_relation == ProtectedStateRelation::Source) {
            return decision(
                OtaReconcileAction::ResetAfterObservedRollback,
                OtaReconcileReason::RollbackObserved);
        }
        return rollbackIsSafe(journal, observation)
            ? decision(OtaReconcileAction::RollbackRunningImage,
                       OtaReconcileReason::TransactionKindMismatch)
            : decision(OtaReconcileAction::Quarantine,
                       OtaReconcileReason::TransactionKindMismatch);
    }

    // A verified source plus terminal target is the only path that grants the
    // caller reset authority.  Target image bytes need not match: corruption
    // may itself have caused the rollback.
    if (phaseMayHaveSelectedTarget(journal.phase) &&
        journal.phase != OtaJournalPhase::Confirmed &&
        journal.phase != OtaJournalPhase::RescueRecoveryMaintenance &&
        !target_selection_lease_valid && !source_return_lease_valid &&
        rollbackObserved(journal, observation) &&
        state_relation == ProtectedStateRelation::Source) {
        if (journal.transaction.kind ==
                OtaTransactionKind::RescueToOperational) {
            // The rescue slot is the only authenticated maintenance source
            // after an operational-target rollback.  Undefined is tolerated
            // for ordinary runtime sources, but cannot establish that this
            // exact rescue was retained and marked VALID.
            return observation.source.state == OtaPlatformImageState::Valid
                ? decision(
                    OtaReconcileAction::PersistRescueRecoveryMaintenance,
                    OtaReconcileReason::RollbackObserved)
                : decision(
                    OtaReconcileAction::Quarantine,
                    OtaReconcileReason::PlatformStateMismatch);
        }
        return decision(
            OtaReconcileAction::ResetAfterObservedRollback,
            OtaReconcileReason::RollbackObserved);
    }

    if (!sourceMatches(journal, observation)) {
        if (observation.running_state ==
                OtaPlatformImageState::PendingVerify) {
            // Rollback is authorized only when the recorded source partition,
            // full image, version, secure floor, and platform state are all
            // freshly established.  With no factory image, an unproven source
            // is not a safe rollback destination.
            return decision(OtaReconcileAction::Quarantine,
                            OtaReconcileReason::ImageMismatch);
        }
        return failClosed(
            journal, observation, OtaReconcileReason::ImageMismatch);
    }

    const bool running_source = runningIs(
        observation, journal.transaction.source_partition);
    const bool running_target = runningIs(
        observation, journal.transaction.target_partition);
    const bool boot_source = bootIs(
        observation, journal.transaction.source_partition);
    const bool boot_target = bootIs(
        observation, journal.transaction.target_partition);

    if (journal.phase == OtaJournalPhase::TargetWriteIntent) {
        const bool target_explicitly_retryable =
            targetExplicitlyDisposable(journal, observation);
        const bool exact_rescue_maintenance_base =
            journal.transaction.kind ==
                OtaTransactionKind::RescueToOperational &&
            observation.source.state == OtaPlatformImageState::Valid &&
            observation.source.capability.role ==
                OtaImageRole::V5RescueMigrator &&
            state_relation == ProtectedStateRelation::Source &&
            running_source && boot_source && !running_target && !boot_target &&
            !target_selection_lease_valid && !source_return_lease_valid &&
            (observation.target.state == OtaPlatformImageState::Valid ||
             observation.target.state == OtaPlatformImageState::Undefined ||
             observation.target.state == OtaPlatformImageState::Invalid ||
             observation.target.state == OtaPlatformImageState::Aborted) &&
            target_explicitly_retryable;
        if (!exact_rescue_maintenance_base) {
            return decision(
                OtaReconcileAction::Quarantine,
                observation.target.evidence_status ==
                        OtaImageEvidenceStatus::ReadFailure
                    ? OtaReconcileReason::ObservationIncomplete
                    : OtaReconcileReason::PlatformStateMismatch);
        }
        if (observation.local_health == OtaLocalHealth::Failed) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::LocalHealthFailed);
        }
        // A reboot revokes the one-shot write permit.  Even an exact target is
        // never promoted here: fresh authority must re-authenticate the same
        // transaction/predecessor, issue a new permit, and rewrite from zero.
        return observation.local_health == OtaLocalHealth::Passed
            ? decision(OtaReconcileAction::ContinueRescueMaintenance)
            : decision(OtaReconcileAction::AwaitLocalHealth);
    }

    if (journal.phase ==
            OtaJournalPhase::RescueValidationTargetWriteIntent) {
        const bool exact_role1_write_base =
            journal.transaction.kind == OtaTransactionKind::RescueValidation &&
            observation.source.state == OtaPlatformImageState::Valid &&
            observation.source.capability.role ==
                OtaImageRole::CompatibilityOperational &&
            state_relation == ProtectedStateRelation::Source &&
            running_source && boot_source && !running_target && !boot_target &&
            !target_selection_lease_valid && !source_return_lease_valid &&
            targetExplicitlyDisposable(journal, observation);
        if (!exact_role1_write_base) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::PlatformStateMismatch);
        }
        if (observation.local_health == OtaLocalHealth::Failed) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::LocalHealthFailed);
        }
        return observation.local_health == OtaLocalHealth::Passed
            ? decision(OtaReconcileAction::ContinueRescueValidationWrite)
            : decision(OtaReconcileAction::AwaitLocalHealth);
    }


    if (journal.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
        targetExplicitlyDisposable(journal, observation)) {
        const bool exact_rescue_maintenance_base =
            journal.transaction.kind ==
                OtaTransactionKind::RescueToOperational &&
            observation.source.state == OtaPlatformImageState::Valid &&
            observation.source.capability.role ==
                OtaImageRole::V5RescueMigrator &&
            state_relation == ProtectedStateRelation::Source &&
            running_source && boot_source && !running_target && !boot_target &&
            !target_selection_lease_valid && !source_return_lease_valid;
        if (!exact_rescue_maintenance_base) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::PlatformStateMismatch);
        }
        if (observation.local_health == OtaLocalHealth::Failed) {
            return decision(
                OtaReconcileAction::Quarantine,
                OtaReconcileReason::LocalHealthFailed);
        }
        return observation.local_health == OtaLocalHealth::Passed
            ? decision(OtaReconcileAction::ContinueRescueMaintenance)
            : decision(OtaReconcileAction::AwaitLocalHealth);
    }

    if (!targetMatches(journal, observation)) {
        return failClosed(
            journal, observation, OtaReconcileReason::ImageMismatch);
    }
    if (journal.phase != OtaJournalPhase::RescueReturnPrepared &&
        journal.phase !=
            OtaJournalPhase::RescueReturnRecoveryMaintenance &&
        !normalSourceState(observation.source.state)) {
        return failClosed(
            journal, observation, OtaReconcileReason::PlatformStateMismatch);
    }

    if ((journal.phase == OtaJournalPhase::ImageVerified ||
         journal.phase == OtaJournalPhase::BootSelected ||
         journal.phase == OtaJournalPhase::RunningPending) &&
        state_relation != ProtectedStateRelation::Source) {
        return failClosed(
            journal, observation, OtaReconcileReason::ProtectedStateMismatch);
    }

    switch (journal.phase) {
        case OtaJournalPhase::ImageVerified:
            // BOOT_SELECTED is write-ahead intent.  Its coordinator step must
            // arm a current-boot lease immediately after readback, then
            // re-enter reconciliation before any set-boot call.  Catch-up
            // from already-changed otadata is intentionally not accepted here.
            if (running_source && boot_source &&
                normalSourceState(observation.source.state) &&
                preselectionTargetState(observation.target.state)) {
                return decision(OtaReconcileAction::PersistBootSelected);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::BootSelected:
            if (running_source && boot_source &&
                normalSourceState(observation.source.state)) {
                if (target_selection_lease_valid &&
                    preselectionTargetState(observation.target.state)) {
                    return decision(OtaReconcileAction::SelectTargetBoot);
                }
                if (!target_selection_lease_valid &&
                    (observation.target.state ==
                         OtaPlatformImageState::Valid ||
                     observation.target.state ==
                         OtaPlatformImageState::Undefined)) {
                    return decision(OtaReconcileAction::ArmSelectionLease);
                }
                return failClosed(
                    journal, observation,
                    OtaReconcileReason::PlatformStateMismatch);
            }
            if (running_source && boot_target &&
                observation.target.state == OtaPlatformImageState::New) {
                return decision(OtaReconcileAction::RebootIntoTarget);
            }
            if (running_target && boot_target &&
                observation.target.state ==
                    OtaPlatformImageState::PendingVerify) {
                return decision(OtaReconcileAction::PersistRunningPending);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::RunningPending:
            if (!running_target || !boot_target ||
                observation.target.state !=
                    OtaPlatformImageState::PendingVerify) {
                return failClosed(
                    journal, observation,
                    OtaReconcileReason::PlatformStateMismatch);
            }
            if (observation.local_health == OtaLocalHealth::Failed) {
                return failClosed(
                    journal, observation,
                    OtaReconcileReason::LocalHealthFailed);
            }
            return observation.local_health == OtaLocalHealth::Passed
                ? decision(OtaReconcileAction::PersistHealthPassed)
                : decision(OtaReconcileAction::AwaitLocalHealth);

        case OtaJournalPhase::HealthPassed:
            if (!running_target || !boot_target) {
                return failClosed(
                    journal, observation, OtaReconcileReason::IdentityMismatch);
            }
            if (observation.target.state ==
                OtaPlatformImageState::PendingVerify) {
                if (state_relation != ProtectedStateRelation::Source) {
                    return failClosed(
                        journal, observation,
                        OtaReconcileReason::ProtectedStateMismatch);
                }
                if (observation.local_health == OtaLocalHealth::Failed) {
                    return failClosed(
                        journal, observation,
                        OtaReconcileReason::LocalHealthFailed);
                }
                return observation.local_health == OtaLocalHealth::Passed
                    ? decision(OtaReconcileAction::MarkRunningValid)
                    : decision(OtaReconcileAction::AwaitLocalHealth);
            }
            if (observation.target.state == OtaPlatformImageState::Valid) {
                if (observation.local_health == OtaLocalHealth::Pending) {
                    return decision(OtaReconcileAction::AwaitLocalHealth);
                }
                if (observation.local_health == OtaLocalHealth::Failed) {
                    return decision(
                        OtaReconcileAction::Quarantine,
                        OtaReconcileReason::LocalHealthFailed);
                }
                if (journal.transaction.kind ==
                        OtaTransactionKind::RescueValidation) {
                    return state_relation == ProtectedStateRelation::Source
                        ? decision(
                            OtaReconcileAction::PersistRescueReturnPrepared)
                        : failClosed(
                            journal, observation,
                            OtaReconcileReason::ProtectedStateMismatch);
                }
                if (journal.transaction.kind ==
                        OtaTransactionKind::
                            EnterParkedRescueForMaintenance) {
                    return state_relation == ProtectedStateRelation::Source
                        ? decision(
                            OtaReconcileAction::PersistRescueMaintenance)
                        : failClosed(
                            journal, observation,
                            OtaReconcileReason::ProtectedStateMismatch);
                }
                if (journal.transaction.kind ==
                        OtaTransactionKind::RescueToOperational) {
                    return state_relation == ProtectedStateRelation::Source
                        ? decision(OtaReconcileAction::PersistConfirmed)
                        : failClosed(
                            journal, observation,
                            OtaReconcileReason::ProtectedStateMismatch);
                }
                if (state_relation == ProtectedStateRelation::Source) {
                    return decision(
                        OtaReconcileAction::ApplyTargetPersistentState);
                }
                if (state_relation ==
                    ProtectedStateRelation::FinalizedTarget) {
                    return decision(OtaReconcileAction::PersistConfirmed);
                }
                return failClosed(
                    journal, observation,
                    OtaReconcileReason::ProtectedStateMismatch);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::Confirmed:
            if (!running_target || !boot_target ||
                observation.target.state != OtaPlatformImageState::Valid) {
                return failClosed(
                    journal, observation,
                    OtaReconcileReason::PlatformStateMismatch);
            }
            if (journal.transaction.kind ==
                    OtaTransactionKind::RescueToOperational) {
                return state_relation == ProtectedStateRelation::Source
                    ? decision(OtaReconcileAction::ContinueNormalBoot)
                    : failClosed(
                        journal, observation,
                        OtaReconcileReason::ProtectedStateMismatch);
            }
            if (state_relation == ProtectedStateRelation::Source) {
                return decision(
                    OtaReconcileAction::ApplyTargetPersistentState);
            }
            if (state_relation == ProtectedStateRelation::FinalizedTarget) {
                return decision(OtaReconcileAction::ContinueNormalBoot);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::ProtectedStateMismatch);

        case OtaJournalPhase::RescueReturnPrepared:
            if (journal.transaction.kind !=
                    OtaTransactionKind::RescueValidation ||
                observation.target.state != OtaPlatformImageState::Valid ||
                state_relation != ProtectedStateRelation::Source) {
                return failClosed(
                    journal, observation,
                    OtaReconcileReason::PlatformStateMismatch);
            }
            if (running_target && boot_target &&
                rollbackTerminal(observation.source.state)) {
                if (observation.local_health == OtaLocalHealth::Failed) {
                    return decision(
                        OtaReconcileAction::Quarantine,
                        OtaReconcileReason::LocalHealthFailed);
                }
                return observation.local_health == OtaLocalHealth::Passed
                    ? decision(
                        OtaReconcileAction::
                            PersistRescueReturnRecoveryMaintenance,
                        OtaReconcileReason::RollbackObserved)
                    : decision(OtaReconcileAction::AwaitLocalHealth);
            }
            if (running_target && boot_target &&
                normalSourceState(observation.source.state) &&
                observation.local_health == OtaLocalHealth::Passed) {
                return source_return_lease_valid
                    ? decision(OtaReconcileAction::SelectSourceBoot)
                    : decision(OtaReconcileAction::ArmSourceReturnLease);
            }
            if (running_target && boot_source &&
                observation.source.state == OtaPlatformImageState::New &&
                observation.local_health == OtaLocalHealth::Passed) {
                return decision(OtaReconcileAction::RebootIntoSource);
            }
            if (running_source && boot_source &&
                observation.source.state ==
                    OtaPlatformImageState::PendingVerify) {
                if (observation.local_health == OtaLocalHealth::Failed) {
                    return decision(
                        OtaReconcileAction::RollbackRunningImage,
                        OtaReconcileReason::LocalHealthFailed);
                }
                return observation.local_health == OtaLocalHealth::Passed
                    ? decision(OtaReconcileAction::MarkRunningValid)
                    : decision(OtaReconcileAction::AwaitLocalHealth);
            }
            if (running_source && boot_source &&
                observation.source.state == OtaPlatformImageState::Valid &&
                observation.local_health == OtaLocalHealth::Passed) {
                return decision(OtaReconcileAction::PersistRescueParked);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::IdentityMismatch);

        case OtaJournalPhase::RescueParked:
            if (journal.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                running_source && boot_source &&
                observation.source.state == OtaPlatformImageState::Valid &&
                observation.target.state == OtaPlatformImageState::Valid &&
                state_relation == ProtectedStateRelation::Source &&
                normalRuntimeRole(observation.source.capability.role)) {
                return decision(OtaReconcileAction::ContinueNormalBoot);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::RescueMaintenance:
            if (journal.transaction.kind ==
                    OtaTransactionKind::EnterParkedRescueForMaintenance &&
                running_target && boot_target &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.target.capability.role ==
                    OtaImageRole::V5RescueMigrator &&
                state_relation == ProtectedStateRelation::Source &&
                observation.local_health == OtaLocalHealth::Passed) {
                return decision(OtaReconcileAction::ContinueRescueMaintenance);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::RescueRecoveryMaintenance:
            if (journal.transaction.kind ==
                    OtaTransactionKind::RescueToOperational &&
                running_source && boot_source &&
                rollbackTerminal(observation.target.state) &&
                observation.source.state == OtaPlatformImageState::Valid &&
                observation.source.capability.role ==
                    OtaImageRole::V5RescueMigrator &&
                state_relation == ProtectedStateRelation::Source) {
                if (observation.local_health == OtaLocalHealth::Failed) {
                    return decision(
                        OtaReconcileAction::Quarantine,
                        OtaReconcileReason::LocalHealthFailed);
                }
                return observation.local_health == OtaLocalHealth::Passed
                    ? decision(
                        OtaReconcileAction::ContinueRescueMaintenance)
                    : decision(OtaReconcileAction::AwaitLocalHealth);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::RescueReturnRecoveryMaintenance:
            if (journal.transaction.kind ==
                    OtaTransactionKind::RescueValidation &&
                running_target && boot_target &&
                rollbackTerminal(observation.source.state) &&
                observation.target.state == OtaPlatformImageState::Valid &&
                observation.target.capability.role ==
                    OtaImageRole::V5RescueMigrator &&
                state_relation == ProtectedStateRelation::Source) {
                if (observation.local_health == OtaLocalHealth::Failed) {
                    return decision(
                        OtaReconcileAction::Quarantine,
                        OtaReconcileReason::LocalHealthFailed);
                }
                return observation.local_health == OtaLocalHealth::Passed
                    ? decision(
                        OtaReconcileAction::ContinueRescueMaintenance)
                    : decision(OtaReconcileAction::AwaitLocalHealth);
            }
            return failClosed(
                journal, observation, OtaReconcileReason::PlatformStateMismatch);

        case OtaJournalPhase::TargetWriteIntent:
            // Handled before target matching so explicit partial/absent target
            // evidence can safely request an authenticated rewrite.
            break;

        case OtaJournalPhase::RescueValidationTargetWriteIntent:
            // Handled before target matching for typed disposable evidence.
            break;

        case OtaJournalPhase::None:
            break;
    }
    return failClosed(
        journal, observation, OtaReconcileReason::PlatformStateMismatch);
}

} // namespace

OtaReconcileDecision reconcileOtaBoot(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    const OtaReconcileDecision reconciled =
        reconcileOtaBootWithoutQualityGate(journal, observation);
    if (observation.journal_quality == OtaJournalQuality::Clean) {
        return reconciled;
    }
    if (observation.journal_quality !=
        OtaJournalQuality::RecoveredCorruptPeer) {
        return failClosed(
            journal, observation, OtaReconcileReason::ObservationIncomplete);
    }
    switch (reconciled.action) {
        case OtaReconcileAction::AwaitLocalHealth:
        case OtaReconcileAction::RollbackRunningImage:
        case OtaReconcileAction::ResetAfterObservedRollback:
        case OtaReconcileAction::Quarantine:
            return reconciled;
        default:
            return decision(OtaReconcileAction::RepairJournalRedundancy);
    }
}

bool makeOtaRollbackProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaRollbackProof &proof
) {
    proof.clear();
    const OtaReconcileDecision reconciled = reconcileOtaBoot(
        journal, observation);
    if (reconciled.action !=
            OtaReconcileAction::ResetAfterObservedRollback &&
        reconciled.action !=
            OtaReconcileAction::PersistRescueRecoveryMaintenance) {
        return false;
    }
    proof.journal_generation = journal.generation;
    memcpy(proof.transaction_digest,
           journal.transaction.transaction_digest,
           sizeof(proof.transaction_digest));
    proof.boot_session_nonce = observation.current_boot_session_nonce;
    proof.running_partition = observation.running_partition;
    proof.boot_partition = observation.boot_partition;
    proof.running_image_size = observation.source.image_size;
    memcpy(proof.running_image_digest, observation.source.image_digest,
           sizeof(proof.running_image_digest));
    proof.running_software_version = observation.source.software_version;
    proof.running_secure_version = observation.source.secure_version;
    proof.hardware_secure_floor_observed =
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete;
    proof.hardware_secure_floor = observation.hardware_secure_floor;
    proof.target_partition = observation.target.partition;
    proof.target_state = observation.target.state ==
            OtaPlatformImageState::Aborted
        ? OtaObservedRollbackState::Aborted
        : OtaObservedRollbackState::Invalid;
    proof.protected_state = OtaObservedProtectedRootState::Loaded;
    proof.board_identity_provisioned =
        observation.protected_state.board_identity_provisioned;
    memcpy(proof.board_id, observation.protected_state.board_id,
           sizeof(proof.board_id));
    proof.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(proof.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(proof.persistent_state_digest));
    proof.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    proof.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    proof.ota_pending_confirmation =
        observation.protected_state.ota_pending_confirmation;
    proof.ota_pending_partition =
        observation.protected_state.ota_pending_partition;
    proof.ota_pending_software_version =
        observation.protected_state.ota_pending_software_version;
    proof.ota_pending_secure_version =
        observation.protected_state.ota_pending_secure_version;
    memcpy(proof.ota_pending_image_digest,
           observation.protected_state.ota_pending_image_digest,
           sizeof(proof.ota_pending_image_digest));
    proof.valid_ = true;
    return true;
}

bool makeOtaRescueReturnRecoveryProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaRescueReturnRecoveryProof &proof
) {
    proof.clear();
    if (reconcileOtaBoot(journal, observation).action !=
            OtaReconcileAction::
                PersistRescueReturnRecoveryMaintenance) {
        return false;
    }
    proof.journal_generation = journal.generation;
    memcpy(proof.transaction_digest,
           journal.transaction.transaction_digest,
           sizeof(proof.transaction_digest));
    proof.boot_session_nonce = observation.current_boot_session_nonce;
    proof.running_partition = observation.running_partition;
    proof.boot_partition = observation.boot_partition;
    proof.running_image_size = observation.target.image_size;
    memcpy(proof.running_image_digest, observation.target.image_digest,
           sizeof(proof.running_image_digest));
    proof.running_software_version = observation.target.software_version;
    proof.running_secure_version = observation.target.secure_version;
    proof.failed_source_partition = observation.source.partition;
    proof.failed_source_state = observation.source.state ==
            OtaPlatformImageState::Aborted
        ? OtaObservedRollbackState::Aborted
        : OtaObservedRollbackState::Invalid;
    proof.hardware_secure_floor_observed =
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete;
    proof.hardware_secure_floor = observation.hardware_secure_floor;
    proof.protected_state = OtaObservedProtectedRootState::Loaded;
    proof.board_identity_provisioned =
        observation.protected_state.board_identity_provisioned;
    memcpy(proof.board_id, observation.protected_state.board_id,
           sizeof(proof.board_id));
    proof.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(proof.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(proof.persistent_state_digest));
    proof.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    proof.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    proof.ota_pending_confirmation =
        observation.protected_state.ota_pending_confirmation;
    proof.ota_pending_partition =
        observation.protected_state.ota_pending_partition;
    proof.ota_pending_software_version =
        observation.protected_state.ota_pending_software_version;
    proof.ota_pending_secure_version =
        observation.protected_state.ota_pending_secure_version;
    memcpy(proof.ota_pending_image_digest,
           observation.protected_state.ota_pending_image_digest,
           sizeof(proof.ota_pending_image_digest));
    proof.valid_ = true;
    return true;
}

bool makeOtaConfirmedResetProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaConfirmedResetProof &proof
) {
    memset(&proof, 0, sizeof(proof));
    proof.running_partition.slot = OtaImageSlot::Ota0;
    proof.boot_partition.slot = OtaImageSlot::Ota0;
    proof.target_partition.slot = OtaImageSlot::Ota0;
    if (journal.phase != OtaJournalPhase::Confirmed ||
        reconcileOtaBoot(journal, observation).action !=
            OtaReconcileAction::ContinueNormalBoot) {
        return false;
    }
    proof.running_partition = observation.running_partition;
    proof.boot_partition = observation.boot_partition;
    proof.target_partition = observation.target.partition;
    proof.running_image_size = observation.target.image_size;
    memcpy(proof.running_image_digest, observation.target.image_digest,
           sizeof(proof.running_image_digest));
    proof.running_software_version = observation.target.software_version;
    proof.running_secure_version = observation.target.secure_version;
    proof.hardware_secure_floor_observed =
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete;
    proof.hardware_secure_floor = observation.hardware_secure_floor;
    proof.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    proof.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    proof.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(proof.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(proof.persistent_state_digest));
    proof.protected_state = OtaObservedProtectedRootState::Loaded;
    proof.board_identity_provisioned =
        observation.protected_state.board_identity_provisioned;
    memcpy(proof.board_id, observation.protected_state.board_id,
           sizeof(proof.board_id));
    proof.target_state = OtaObservedConfirmedState::Valid;
    return true;
}

namespace {

void copyTerminalImage(
    const OtaObservedImage &observed,
    OtaTerminalImageIdentity &output
) {
    memset(&output, 0, sizeof(output));
    output.capability = observed.capability;
    output.partition = observed.partition;
    output.image_size = observed.image_size;
    memcpy(output.image_digest, observed.image_digest,
           sizeof(output.image_digest));
    output.software_version = observed.software_version;
    output.secure_version = observed.secure_version;
    switch (observed.state) {
        case OtaPlatformImageState::Invalid:
            output.state = OtaTerminalImageState::Invalid;
            break;
        case OtaPlatformImageState::Aborted:
            output.state = OtaTerminalImageState::Aborted;
            break;
        default:
            output.state = OtaTerminalImageState::Valid;
            break;
    }
}

bool terminalImageEqual(
    const OtaTerminalImageIdentity &left,
    const OtaTerminalImageIdentity &right
) {
    return capabilityEqual(left.capability, right.capability) &&
        otaPartitionIdentityEqual(left.partition, right.partition) &&
        left.image_size == right.image_size &&
        bytesEqual(left.image_digest, right.image_digest,
                   sizeof(left.image_digest)) &&
        left.software_version == right.software_version &&
        left.secure_version == right.secure_version &&
        left.state == right.state;
}

bool terminalReceiptEqual(
    const OtaTerminalReceipt &left,
    const OtaTerminalReceipt &right
) {
    return left.journal_generation == right.journal_generation &&
        left.phase == right.phase &&
        left.transaction_kind == right.transaction_kind &&
        bytesEqual(left.transaction_digest, right.transaction_digest,
                   sizeof(left.transaction_digest)) &&
        left.predecessor_receipt.journal_generation ==
            right.predecessor_receipt.journal_generation &&
        left.predecessor_receipt.phase ==
            right.predecessor_receipt.phase &&
        left.predecessor_receipt.transaction_kind ==
            right.predecessor_receipt.transaction_kind &&
        bytesEqual(left.predecessor_receipt.transaction_digest,
                   right.predecessor_receipt.transaction_digest,
                   sizeof(left.predecessor_receipt.transaction_digest)) &&
        bytesEqual(left.board_id, right.board_id,
                   sizeof(left.board_id)) &&
        otaPartitionIdentityEqual(left.running_partition,
                                  right.running_partition) &&
        otaPartitionIdentityEqual(left.boot_partition,
                                  right.boot_partition) &&
        left.hardware_secure_floor_observed ==
            right.hardware_secure_floor_observed &&
        left.hardware_secure_floor == right.hardware_secure_floor &&
        terminalImageEqual(left.source, right.source) &&
        terminalImageEqual(left.target, right.target) &&
        left.protected_state == right.protected_state &&
        left.board_identity_provisioned ==
            right.board_identity_provisioned &&
        left.persistent_state_generation ==
            right.persistent_state_generation &&
        bytesEqual(left.persistent_state_digest,
                   right.persistent_state_digest,
                   sizeof(left.persistent_state_digest)) &&
        left.persistent_installed_software_version ==
            right.persistent_installed_software_version &&
        left.persistent_minimum_secure_version ==
            right.persistent_minimum_secure_version &&
        left.ota_pending_confirmation ==
            right.ota_pending_confirmation &&
        left.ota_pending_partition == right.ota_pending_partition &&
        left.ota_pending_software_version ==
            right.ota_pending_software_version &&
        left.ota_pending_secure_version ==
            right.ota_pending_secure_version &&
        bytesEqual(left.ota_pending_image_digest,
                   right.ota_pending_image_digest,
                   sizeof(left.ota_pending_image_digest));
}

} // namespace

bool makeOtaTerminalReceipt(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaTerminalReceipt &receipt
) {
    memset(&receipt, 0, sizeof(receipt));
    receipt.running_partition.slot = OtaImageSlot::Ota0;
    receipt.boot_partition.slot = OtaImageSlot::Ota0;
    receipt.source.partition.slot = OtaImageSlot::Ota0;
    receipt.target.partition.slot = OtaImageSlot::Ota0;
    const OtaReconcileDecision reconciled = reconcileOtaBoot(
        journal, observation);
    const bool terminal =
        (journal.phase == OtaJournalPhase::Confirmed &&
         reconciled.action == OtaReconcileAction::ContinueNormalBoot) ||
        (journal.phase == OtaJournalPhase::RescueParked &&
         reconciled.action == OtaReconcileAction::ContinueNormalBoot) ||
        (journal.phase == OtaJournalPhase::RescueMaintenance &&
         reconciled.action ==
            OtaReconcileAction::ContinueRescueMaintenance) ||
        (journal.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
         reconciled.action ==
            OtaReconcileAction::ContinueRescueMaintenance) ||
        (journal.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance &&
         reconciled.action ==
            OtaReconcileAction::ContinueRescueMaintenance);
    const bool source_terminal =
        observation.source.state == OtaPlatformImageState::Valid ||
        (journal.phase ==
            OtaJournalPhase::RescueReturnRecoveryMaintenance &&
         rollbackTerminal(observation.source.state));
    const bool target_terminal =
        observation.target.state == OtaPlatformImageState::Valid ||
        (journal.phase == OtaJournalPhase::RescueRecoveryMaintenance &&
         rollbackTerminal(observation.target.state));
    if (!terminal || observation.local_health != OtaLocalHealth::Passed ||
        !source_terminal ||
        !target_terminal ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete) {
        return false;
    }
    receipt.journal_generation = journal.generation;
    receipt.phase = journal.phase;
    receipt.transaction_kind = journal.transaction.kind;
    memcpy(receipt.transaction_digest,
           journal.transaction.transaction_digest,
           sizeof(receipt.transaction_digest));
    receipt.predecessor_receipt =
        journal.transaction.predecessor_receipt;
    memcpy(receipt.board_id, journal.transaction.board_id,
           sizeof(receipt.board_id));
    receipt.running_partition = observation.running_partition;
    receipt.boot_partition = observation.boot_partition;
    receipt.hardware_secure_floor_observed = true;
    receipt.hardware_secure_floor = observation.hardware_secure_floor;
    copyTerminalImage(observation.source, receipt.source);
    copyTerminalImage(observation.target, receipt.target);
    receipt.protected_state = OtaObservedProtectedRootState::Loaded;
    receipt.board_identity_provisioned =
        observation.protected_state.board_identity_provisioned;
    receipt.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(receipt.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(receipt.persistent_state_digest));
    receipt.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    receipt.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    receipt.ota_pending_confirmation =
        observation.protected_state.ota_pending_confirmation;
    receipt.ota_pending_partition =
        observation.protected_state.ota_pending_partition;
    receipt.ota_pending_software_version =
        observation.protected_state.ota_pending_software_version;
    receipt.ota_pending_secure_version =
        observation.protected_state.ota_pending_secure_version;
    memcpy(receipt.ota_pending_image_digest,
           observation.protected_state.ota_pending_image_digest,
           sizeof(receipt.ota_pending_image_digest));
    return true;
}

bool validateOtaTerminalReceipt(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const OtaTerminalReceipt &receipt
) {
    OtaTerminalReceipt expected = {};
    const bool valid = makeOtaTerminalReceipt(
        journal, observation, expected) &&
        terminalReceiptEqual(expected, receipt);
    memset(&expected, 0, sizeof(expected));
    return valid;
}

bool makeOtaCompatibilityBridgeProof(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    OtaCompatibilityBridgeProof &proof
) {
    memset(&proof, 0, sizeof(proof));
    proof.running_partition.slot = OtaImageSlot::Ota0;
    proof.boot_partition.slot = OtaImageSlot::Ota0;
    proof.compatibility_image.partition.slot = OtaImageSlot::Ota0;
    if (journal.schema_version != kOtaJournalSchemaVersion ||
        journal.phase != OtaJournalPhase::None ||
        reconcileOtaBoot(journal, observation).action !=
            OtaReconcileAction::ContinueNormalBoot ||
        observation.running_state != OtaPlatformImageState::Valid ||
        observation.running_image.state != OtaPlatformImageState::Valid ||
        observation.running_image.capability.role !=
            OtaImageRole::CompatibilityOperational ||
        observation.local_health != OtaLocalHealth::Passed ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        observation.hardware_secure_floor == 0 ||
        observation.hardware_secure_floor !=
            observation.running_image.secure_version ||
        observation.protected_state.status !=
            OtaProtectedStateStatus::Loaded ||
        observation.protected_state.ota_pending_confirmation ||
        !pendingStateEmpty(observation.protected_state)) {
        return false;
    }
    proof.journal_schema_version = journal.schema_version;
    proof.journal_generation = journal.generation;
    proof.boot_session_nonce = observation.current_boot_session_nonce;
    memcpy(proof.board_id, observation.protected_state.board_id,
           sizeof(proof.board_id));
    proof.running_partition = observation.running_partition;
    proof.boot_partition = observation.boot_partition;
    copyTerminalImage(observation.running_image,
                      proof.compatibility_image);
    proof.hardware_secure_floor = observation.hardware_secure_floor;
    proof.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(proof.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(proof.persistent_state_digest));
    proof.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    proof.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    return true;
}

} // namespace production
} // namespace rangelink
