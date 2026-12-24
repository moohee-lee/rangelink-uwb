#include "rangelink_production/ota_coordinator.h"

#include <string.h>

#include "rangelink_production/crypto_provider.h"
#include "rangelink_production/migration_authority.h"
#include "rangelink_production/ota_image_descriptor.h"

namespace rangelink {
namespace production {
namespace {

OtaCoordinatorResult result(
    OtaCoordinatorStatus status,
    const OtaReconcileDecision &decision,
    OtaMutationKind mutation = OtaMutationKind::None,
    bool mutation_succeeded = false
) {
    const OtaCoordinatorResult value = {
        status, decision, mutation, mutation_succeeded,
    };
    return value;
}

bool leaseEqual(
    const OtaSelectionLease &left,
    const OtaSelectionLease &right
) {
    return left.status == right.status &&
        left.purpose == right.purpose &&
        left.boot_session_nonce == right.boot_session_nonce &&
        left.journal_generation == right.journal_generation &&
        CryptoProvider::constantTimeEqual(
            left.transaction_digest, right.transaction_digest,
            sizeof(left.transaction_digest)) &&
        otaPartitionIdentityEqual(left.destination_partition,
                                  right.destination_partition);
}

bool imageIdentityEqual(
    const OtaMaintenanceLease &lease,
    const OtaObservedImage &image
) {
    return image.evidence_status == OtaImageEvidenceStatus::Verified &&
        otaPartitionIdentityEqual(lease.source_partition, image.partition) &&
        lease.source_image_size == image.image_size &&
        lease.source_software_version == image.software_version &&
        lease.source_secure_version == image.secure_version &&
        CryptoProvider::constantTimeEqual(
            lease.source_image_digest, image.image_digest,
            sizeof(lease.source_image_digest));
}

bool bytesNonzero(const uint8_t *bytes, size_t length) {
    uint8_t aggregate = 0;
    for (size_t index = 0; index < length; ++index) {
        aggregate = static_cast<uint8_t>(aggregate | bytes[index]);
    }
    return aggregate != 0;
}

bool isLegacyPendingWithoutJournal(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    return journal.phase == OtaJournalPhase::None &&
        observation.protected_state.status == OtaProtectedStateStatus::Loaded &&
        observation.protected_state.ota_pending_confirmation;
}

} // namespace

OtaBootCoordinator::OtaBootCoordinator()
    : boot_session_nonce_(0), last_observation_sequence_(0),
      selection_lease_{}, started_(false), quarantined_(false) {
    selection_lease_.status = OtaSelectionLeaseStatus::Absent;
    selection_lease_.purpose = OtaSelectionLeasePurpose::None;
}

bool OtaBootCoordinator::beginBootSession(
    uint64_t nonzero_boot_session_nonce
) {
    if (nonzero_boot_session_nonce == 0 || started_) return false;
    boot_session_nonce_ = nonzero_boot_session_nonce;
    last_observation_sequence_ = 0;
    memset(&selection_lease_, 0, sizeof(selection_lease_));
    selection_lease_.status = OtaSelectionLeaseStatus::Absent;
    selection_lease_.purpose = OtaSelectionLeasePurpose::None;
    started_ = true;
    quarantined_ = false;
    return true;
}

void OtaBootCoordinator::populateVolatileEvidence(
    OtaBootObservation &observation
) const {
    observation.current_boot_session_nonce = boot_session_nonce_;
    observation.selection_lease = selection_lease_;
}

OtaCoordinatorResult OtaBootCoordinator::step(
    uint64_t observation_sequence,
    const OtaBootObservation &observation,
    AtomicOtaJournalStore &journal_store,
    OtaJournalBlobStore &journal_blobs,
    OtaJournalRecord &journal,
    OtaCoordinatorPlatformOps &platform
) {
    const OtaReconcileDecision fallback = {
        OtaReconcileAction::Quarantine,
        OtaReconcileReason::ObservationIncomplete,
    };
    if (quarantined_) {
        return result(OtaCoordinatorStatus::Quarantined, fallback);
    }
    if (!started_ || observation.current_boot_session_nonce !=
            boot_session_nonce_) {
        quarantined_ = true;
        return result(OtaCoordinatorStatus::InvalidBootSession, fallback);
    }
    if (observation_sequence == 0 || observation_sequence <=
            last_observation_sequence_) {
        return result(OtaCoordinatorStatus::AwaitingFreshObservation, fallback);
    }
    last_observation_sequence_ = observation_sequence;
    if (!leaseEqual(observation.selection_lease, selection_lease_)) {
        quarantined_ = true;
        return result(OtaCoordinatorStatus::InvalidLeaseEvidence, fallback);
    }

    const bool legacy_pending = isLegacyPendingWithoutJournal(
        journal, observation);
    const OtaReconcileDecision decision = reconcileOtaBoot(
        journal, observation);
    bool ok = false;
    OtaJournalStatus journal_status = OtaJournalStatus::Ok;
    switch (decision.action) {
        case OtaReconcileAction::ContinueNormalBoot:
        case OtaReconcileAction::ContinueRescueMaintenance:
        case OtaReconcileAction::ContinueRescueValidationWrite:
            return result(OtaCoordinatorStatus::Ok, decision);
        case OtaReconcileAction::AwaitLocalHealth:
            return result(OtaCoordinatorStatus::Ok, decision);

        case OtaReconcileAction::ArmSelectionLease:
            selection_lease_.status =
                OtaSelectionLeaseStatus::ArmedForCurrentBoot;
            selection_lease_.purpose =
                OtaSelectionLeasePurpose::SelectTarget;
            selection_lease_.boot_session_nonce = boot_session_nonce_;
            selection_lease_.journal_generation = journal.generation;
            memcpy(selection_lease_.transaction_digest,
                   journal.transaction.transaction_digest,
                   sizeof(selection_lease_.transaction_digest));
            selection_lease_.destination_partition =
                journal.transaction.target_partition;
            return result(OtaCoordinatorStatus::Ok, decision,
                          OtaMutationKind::ArmSelectionLease, true);

        case OtaReconcileAction::SelectTargetBoot:
            ok = platform.selectBootPartition(journal.transaction.target_partition);
            return result(ok ? OtaCoordinatorStatus::Ok
                             : OtaCoordinatorStatus::PlatformFailure,
                          decision, OtaMutationKind::SelectTargetBoot, ok);

        case OtaReconcileAction::PersistBootSelected:
            journal_status = journal_store.advance(
                journal_blobs, journal, OtaJournalPhase::ImageVerified,
                OtaJournalPhase::BootSelected);
            if (journal_status == OtaJournalStatus::Ok) {
                selection_lease_.status =
                    OtaSelectionLeaseStatus::ArmedForCurrentBoot;
                selection_lease_.purpose =
                    OtaSelectionLeasePurpose::SelectTarget;
                selection_lease_.boot_session_nonce = boot_session_nonce_;
                selection_lease_.journal_generation = journal.generation;
                memcpy(selection_lease_.transaction_digest,
                       journal.transaction.transaction_digest,
                       sizeof(selection_lease_.transaction_digest));
                selection_lease_.destination_partition =
                    journal.transaction.target_partition;
            }
            break;

        case OtaReconcileAction::RebootIntoTarget:
            ok = platform.restart();
            return result(ok ? OtaCoordinatorStatus::Ok
                             : OtaCoordinatorStatus::PlatformFailure,
                          decision, OtaMutationKind::Restart, ok);

        case OtaReconcileAction::PersistRunningPending:
            journal_status = journal_store.advance(
                journal_blobs, journal, OtaJournalPhase::BootSelected,
                OtaJournalPhase::RunningPending);
            break;

        case OtaReconcileAction::PersistHealthPassed:
            journal_status = journal_store.advance(
                journal_blobs, journal, OtaJournalPhase::RunningPending,
                OtaJournalPhase::HealthPassed);
            break;

        case OtaReconcileAction::RollbackRunningImage:
            ok = platform.rollbackRunningImageAndReboot();
            return result(ok
                    ? (legacy_pending
                        ? OtaCoordinatorStatus::LegacyPendingRejected
                        : OtaCoordinatorStatus::Ok)
                    : OtaCoordinatorStatus::PlatformFailure,
                decision, OtaMutationKind::RollbackAndReboot, ok);

        case OtaReconcileAction::MarkRunningValid:
            ok = platform.markRunningImageValid();
            return result(ok ? OtaCoordinatorStatus::Ok
                             : OtaCoordinatorStatus::PlatformFailure,
                          decision, OtaMutationKind::MarkRunningValid, ok);

        case OtaReconcileAction::ApplyTargetPersistentState:
            ok = platform.applyTargetPersistentState(journal.transaction);
            return result(ok ? OtaCoordinatorStatus::Ok
                             : OtaCoordinatorStatus::PlatformFailure,
                          decision,
                          OtaMutationKind::ApplyTargetPersistentState, ok);

        case OtaReconcileAction::PersistConfirmed:
            journal_status = journal_store.advance(
                journal_blobs, journal, OtaJournalPhase::HealthPassed,
                OtaJournalPhase::Confirmed);
            break;

        case OtaReconcileAction::PersistRescueReturnPrepared:
            journal_status = journal_store.advance(
                journal_blobs, journal, OtaJournalPhase::HealthPassed,
                OtaJournalPhase::RescueReturnPrepared);
            break;

        case OtaReconcileAction::ArmSourceReturnLease:
            selection_lease_.status =
                OtaSelectionLeaseStatus::ArmedForCurrentBoot;
            selection_lease_.purpose =
                OtaSelectionLeasePurpose::ReturnToSource;
            selection_lease_.boot_session_nonce = boot_session_nonce_;
            selection_lease_.journal_generation = journal.generation;
            memcpy(selection_lease_.transaction_digest,
                   journal.transaction.transaction_digest,
                   sizeof(selection_lease_.transaction_digest));
            selection_lease_.destination_partition =
                journal.transaction.source_partition;
            return result(OtaCoordinatorStatus::Ok, decision,
                          OtaMutationKind::ArmSourceReturnLease, true);

        case OtaReconcileAction::SelectSourceBoot:
            ok = platform.selectBootPartition(
                journal.transaction.source_partition);
            return result(ok ? OtaCoordinatorStatus::Ok
                             : OtaCoordinatorStatus::PlatformFailure,
                          decision, OtaMutationKind::SelectSourceBoot, ok);

        case OtaReconcileAction::RebootIntoSource:
            ok = platform.restart();
            return result(ok ? OtaCoordinatorStatus::Ok
                             : OtaCoordinatorStatus::PlatformFailure,
                          decision, OtaMutationKind::Restart, ok);

        case OtaReconcileAction::PersistRescueParked:
            journal_status = journal_store.advance(
                journal_blobs, journal,
                OtaJournalPhase::RescueReturnPrepared,
                OtaJournalPhase::RescueParked);
            break;

        case OtaReconcileAction::PersistRescueMaintenance:
            journal_status = journal_store.advance(
                journal_blobs, journal, OtaJournalPhase::HealthPassed,
                OtaJournalPhase::RescueMaintenance);
            break;

        case OtaReconcileAction::PersistRescueRecoveryMaintenance: {
            OtaRollbackProof proof;
            if (!makeOtaRollbackProof(journal, observation, proof)) {
                quarantined_ = true;
                return result(OtaCoordinatorStatus::ProofFailure, decision);
            }
            journal_status =
                journal_store.parkRescueAfterOperationalRollback(
                    journal_blobs, journal, proof);
            break;
        }

        case OtaReconcileAction::PersistRescueReturnRecoveryMaintenance: {
            OtaRescueReturnRecoveryProof proof;
            if (!makeOtaRescueReturnRecoveryProof(
                    journal, observation, proof)) {
                quarantined_ = true;
                return result(OtaCoordinatorStatus::ProofFailure, decision);
            }
            journal_status =
                journal_store.parkRescueAfterSourceReturnRollback(
                    journal_blobs, journal, proof);
            break;
        }

        case OtaReconcileAction::ResetAfterObservedRollback: {
            OtaRollbackProof proof;
            if (!makeOtaRollbackProof(journal, observation, proof)) {
                quarantined_ = true;
                return result(OtaCoordinatorStatus::ProofFailure, decision);
            }
            journal_status = journal_store.resetAfterObservedRollback(
                journal_blobs, journal, proof);
            break;
        }

        case OtaReconcileAction::RepairJournalRedundancy:
            journal_status = journal_store.repairRedundancy(
                journal_blobs, journal);
            break;

        case OtaReconcileAction::Quarantine:
            quarantined_ = true;
            return result(legacy_pending
                    ? OtaCoordinatorStatus::LegacyPendingRejected
                    : OtaCoordinatorStatus::Quarantined,
                decision);
    }

    ok = journal_status == OtaJournalStatus::Ok;
    if (!ok) quarantined_ = true;
    OtaMutationKind mutation = OtaMutationKind::None;
    switch (decision.action) {
        case OtaReconcileAction::PersistBootSelected:
            mutation = OtaMutationKind::PersistBootSelected;
            break;
        case OtaReconcileAction::PersistRunningPending:
            mutation = OtaMutationKind::PersistRunningPending;
            break;
        case OtaReconcileAction::PersistHealthPassed:
            mutation = OtaMutationKind::PersistHealthPassed;
            break;
        case OtaReconcileAction::PersistConfirmed:
            mutation = OtaMutationKind::PersistConfirmed;
            break;
        case OtaReconcileAction::PersistRescueReturnPrepared:
            mutation = OtaMutationKind::PersistRescueReturnPrepared;
            break;
        case OtaReconcileAction::PersistRescueParked:
            mutation = OtaMutationKind::PersistRescueParked;
            break;
        case OtaReconcileAction::PersistRescueMaintenance:
            mutation = OtaMutationKind::PersistRescueMaintenance;
            break;
        case OtaReconcileAction::PersistRescueRecoveryMaintenance:
            mutation = OtaMutationKind::PersistRescueRecoveryMaintenance;
            break;
        case OtaReconcileAction::PersistRescueReturnRecoveryMaintenance:
            mutation =
                OtaMutationKind::PersistRescueReturnRecoveryMaintenance;
            break;
        case OtaReconcileAction::ResetAfterObservedRollback:
            mutation = OtaMutationKind::ResetAfterObservedRollback;
            break;
        case OtaReconcileAction::RepairJournalRedundancy:
            mutation = OtaMutationKind::RepairJournalRedundancy;
            break;
        default:
            break;
    }
    const OtaCoordinatorStatus final_status = ok &&
            decision.action == OtaReconcileAction::RepairJournalRedundancy
        ? OtaCoordinatorStatus::AwaitingFreshObservation
        : ok ? OtaCoordinatorStatus::Ok
             : OtaCoordinatorStatus::JournalFailure;
    return result(final_status, decision, mutation, ok);
}

const OtaSelectionLease &OtaBootCoordinator::selectionLease() const {
    return selection_lease_;
}

bool OtaBootCoordinator::quarantined() const { return quarantined_; }

OtaMaintenanceLeaseManager::OtaMaintenanceLeaseManager()
    : lease_{}, source_contract_{} {}

VerifiedOtaSourceImageEvidence::VerifiedOtaSourceImageEvidence()
    : valid_(false), board_id_{}, contract_{} {}

bool VerifiedOtaSourceImageEvidence::valid() const { return valid_; }

#if defined(RANGELINK_PHASE2_C3_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
VerifiedOtaSourceImageEvidence
VerifiedOtaSourceImageEvidence::sealForTesting(
    const uint8_t board_id[16],
    const OtaImageContract &contract
) {
    VerifiedOtaSourceImageEvidence evidence;
    if (board_id != nullptr) {
        evidence.valid_ = true;
        memcpy(evidence.board_id_, board_id, sizeof(evidence.board_id_));
        evidence.contract_ = contract;
    }
    return evidence;
}
#endif

bool OtaMaintenanceLeaseManager::acquire(
    const uint8_t board_id[16],
    const VerifiedOtaSourceImageEvidence &source_evidence,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) {
    release();
    if (board_id == nullptr || !source_evidence.valid_ ||
        journal.phase != OtaJournalPhase::None ||
        observation.current_boot_session_nonce == 0 ||
        observation.status != OtaObservationStatus::Complete ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        observation.journal_quality != OtaJournalQuality::Clean ||
        observation.local_health != OtaLocalHealth::Passed ||
        reconcileOtaBoot(journal, observation).action !=
            OtaReconcileAction::ContinueNormalBoot) {
        return false;
    }
    const OtaImageContract &source_contract = source_evidence.contract_;
    if (!observation.protected_state.board_identity_provisioned ||
        observation.protected_state.status !=
            OtaProtectedStateStatus::Loaded ||
        observation.protected_state.active_generation == 0 ||
        !bytesNonzero(observation.protected_state.active_digest,
                      sizeof(observation.protected_state.active_digest)) ||
        !otaImageRoleAllowsNormalRuntime(source_contract.role) ||
        !otaImageRoleContractValid(
            source_contract.role, source_contract.reader_abi,
            source_contract.writer_schema,
            source_contract.readable_schema_mask,
            source_contract.journal_abi, source_contract.authority_abi,
            source_contract.feature_mask) ||
        memcmp(source_contract.product_id, kRangeLinkOtaProductId,
               sizeof(source_contract.product_id)) != 0 ||
        !isCanonicalOtaPartition(source_contract.partition) ||
        source_contract.image_size == 0 ||
        source_contract.image_size > source_contract.partition.size ||
        !bytesNonzero(source_contract.image_digest,
                      sizeof(source_contract.image_digest)) ||
        !CryptoProvider::constantTimeEqual(
            board_id, observation.protected_state.board_id,
            sizeof(source_evidence.board_id_)) ||
        !CryptoProvider::constantTimeEqual(
            board_id, source_evidence.board_id_,
            sizeof(source_evidence.board_id_)) ||
        !otaPartitionIdentityEqual(source_contract.partition,
                                   observation.running_partition) ||
        source_contract.image_size != observation.running_image.image_size ||
        source_contract.verified_image_length != source_contract.image_size ||
        source_contract.software_version !=
            observation.running_image.software_version ||
        source_contract.secure_version !=
            observation.running_image.secure_version ||
        source_contract.secure_version !=
            observation.hardware_secure_floor ||
        !otaImageContractMatchesBinding(
            source_contract, observation.running_image.capability) ||
        !CryptoProvider::constantTimeEqual(
            source_contract.image_digest,
            observation.running_image.image_digest,
            sizeof(source_contract.image_digest))) {
        return false;
    }
    uint8_t board_or = 0;
    for (size_t index = 0; index < sizeof(lease_.board_id); ++index) {
        board_or = static_cast<uint8_t>(board_or | board_id[index]);
    }
    if (board_or == 0) return false;
    lease_.active = true;
    lease_.mode = OtaMaintenanceLeaseMode::NormalRuntime;
    lease_.boot_session_nonce = observation.current_boot_session_nonce;
    lease_.journal_generation = journal.generation;
    lease_.journal_phase = journal.phase;
    lease_.transaction_kind = OtaTransactionKind::Unknown;
    memcpy(lease_.board_id, board_id, sizeof(lease_.board_id));
    lease_.source_partition = observation.running_partition;
    lease_.source_image_size = observation.running_image.image_size;
    lease_.source_software_version =
        observation.running_image.software_version;
    lease_.source_secure_version = observation.running_image.secure_version;
    lease_.hardware_secure_floor = observation.hardware_secure_floor;
    memcpy(lease_.source_image_digest, observation.running_image.image_digest,
           sizeof(lease_.source_image_digest));
    lease_.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(lease_.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(lease_.persistent_state_digest));
    lease_.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    lease_.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    source_contract_ = source_contract;
    return true;
}

bool OtaMaintenanceLeaseManager::acquireRescueMaintenance(
    const uint8_t board_id[16],
    const VerifiedOtaSourceImageEvidence &source_evidence,
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation,
    const OtaTerminalReceipt &receipt,
    OtaDurableAuthorityAcceptance &acceptance
) {
    release();
    bool authorized = false;
#if defined(RANGELINK_OTA_C2A_STANDALONE) || \
    defined(RANGELINK_NATIVE_TESTING)
    if (acceptance.issuer_ ==
        reinterpret_cast<AtomicMigrationAuthorityStore *>(
            static_cast<uintptr_t>(1U))) {
        authorized = acceptance.matches(
            OtaAuthorityAcceptancePurpose::AcquireRescueMaintenanceLease,
            receipt);
        acceptance.clear();
    } else
#endif
    if (acceptance.issuer_ != nullptr) {
        AtomicMigrationAuthorityStore *const issuer = acceptance.issuer_;
        authorized = issuer->consumeOtaDurableAuthorityAcceptanceBinding(
            acceptance,
            OtaAuthorityAcceptancePurpose::AcquireRescueMaintenanceLease,
            receipt);
    } else {
        acceptance.clear();
    }
    if (board_id == nullptr || !source_evidence.valid_ ||
        !authorized ||
        ((journal.phase != OtaJournalPhase::RescueMaintenance ||
          journal.transaction.kind !=
            OtaTransactionKind::EnterParkedRescueForMaintenance) &&
         (journal.phase != OtaJournalPhase::RescueRecoveryMaintenance ||
          journal.transaction.kind !=
            OtaTransactionKind::RescueToOperational) &&
         (journal.phase !=
                OtaJournalPhase::RescueReturnRecoveryMaintenance ||
          journal.transaction.kind !=
            OtaTransactionKind::RescueValidation)) ||
        observation.hardware_secure_floor_status !=
            OtaHardwareSecureFloorStatus::Complete ||
        !validateOtaTerminalReceipt(journal, observation, receipt) ||
        reconcileOtaBoot(journal, observation).action !=
            OtaReconcileAction::ContinueRescueMaintenance) {
        return false;
    }
    const OtaImageContract &source_contract = source_evidence.contract_;
    const OtaPartitionIdentity &expected_rescue_partition =
        journal.phase == OtaJournalPhase::RescueMaintenance ||
                journal.phase ==
                    OtaJournalPhase::RescueReturnRecoveryMaintenance
        ? journal.transaction.target_partition
        : journal.transaction.source_partition;
    if (source_contract.role != OtaImageRole::V5RescueMigrator ||
        !otaImageRoleContractValid(
            source_contract.role, source_contract.reader_abi,
            source_contract.writer_schema,
            source_contract.readable_schema_mask,
            source_contract.journal_abi, source_contract.authority_abi,
            source_contract.feature_mask) ||
        memcmp(source_contract.product_id, kRangeLinkOtaProductId,
               sizeof(source_contract.product_id)) != 0 ||
        !otaImageContractMatchesBinding(
            source_contract, observation.running_image.capability) ||
        !otaPartitionIdentityEqual(source_contract.partition,
                                   expected_rescue_partition) ||
        !otaPartitionIdentityEqual(source_contract.partition,
                                   observation.running_partition) ||
        source_contract.image_size != observation.running_image.image_size ||
        source_contract.verified_image_length != source_contract.image_size ||
        source_contract.software_version !=
            observation.running_image.software_version ||
        source_contract.secure_version !=
            observation.running_image.secure_version ||
        source_contract.secure_version !=
            observation.hardware_secure_floor ||
        !CryptoProvider::constantTimeEqual(
            source_contract.image_digest,
            observation.running_image.image_digest,
            sizeof(source_contract.image_digest)) ||
        !CryptoProvider::constantTimeEqual(
            board_id, source_evidence.board_id_,
            sizeof(source_evidence.board_id_)) ||
        !CryptoProvider::constantTimeEqual(
            board_id, observation.protected_state.board_id,
            sizeof(source_evidence.board_id_))) {
        return false;
    }
    lease_.active = true;
    lease_.mode = OtaMaintenanceLeaseMode::RescueRuntime;
    lease_.boot_session_nonce = observation.current_boot_session_nonce;
    lease_.journal_generation = journal.generation;
    lease_.journal_phase = journal.phase;
    lease_.transaction_kind = journal.transaction.kind;
    memcpy(lease_.transaction_digest,
           journal.transaction.transaction_digest,
           sizeof(lease_.transaction_digest));
    memcpy(lease_.board_id, board_id, sizeof(lease_.board_id));
    lease_.source_partition = observation.running_partition;
    lease_.source_image_size = observation.running_image.image_size;
    lease_.source_software_version =
        observation.running_image.software_version;
    lease_.source_secure_version = observation.running_image.secure_version;
    lease_.hardware_secure_floor = observation.hardware_secure_floor;
    memcpy(lease_.source_image_digest, observation.running_image.image_digest,
           sizeof(lease_.source_image_digest));
    lease_.persistent_state_generation =
        observation.protected_state.active_generation;
    memcpy(lease_.persistent_state_digest,
           observation.protected_state.active_digest,
           sizeof(lease_.persistent_state_digest));
    lease_.persistent_installed_software_version =
        observation.protected_state.installed_software_version;
    lease_.persistent_minimum_secure_version =
        observation.protected_state.minimum_secure_version;
    source_contract_ = source_contract;
    return true;
}

bool OtaMaintenanceLeaseManager::validate(
    const OtaJournalRecord &journal,
    const OtaBootObservation &observation
) const {
    const bool normal = lease_.mode ==
        OtaMaintenanceLeaseMode::NormalRuntime;
    const bool rescue = lease_.mode ==
        OtaMaintenanceLeaseMode::RescueRuntime;
    if (!lease_.active || (!normal && !rescue) ||
        journal.phase != lease_.journal_phase ||
        journal.generation != lease_.journal_generation ||
        (normal && (journal.phase != OtaJournalPhase::None ||
                    lease_.transaction_kind !=
                        OtaTransactionKind::Unknown)) ||
        (rescue &&
         ((journal.phase != OtaJournalPhase::RescueMaintenance &&
           journal.phase != OtaJournalPhase::RescueRecoveryMaintenance &&
           journal.phase !=
                OtaJournalPhase::RescueReturnRecoveryMaintenance) ||
          journal.transaction.kind != lease_.transaction_kind ||
          !CryptoProvider::constantTimeEqual(
              journal.transaction.transaction_digest,
              lease_.transaction_digest,
              sizeof(lease_.transaction_digest))))) {
        return false;
    }
    const OtaReconcileAction expected_action = normal
        ? OtaReconcileAction::ContinueNormalBoot
        : OtaReconcileAction::ContinueRescueMaintenance;
    return
        observation.current_boot_session_nonce == lease_.boot_session_nonce &&
        observation.status == OtaObservationStatus::Complete &&
        observation.hardware_secure_floor_status ==
            OtaHardwareSecureFloorStatus::Complete &&
        observation.hardware_secure_floor == lease_.hardware_secure_floor &&
        observation.hardware_secure_floor == lease_.source_secure_version &&
        observation.journal_quality == OtaJournalQuality::Clean &&
        observation.local_health == OtaLocalHealth::Passed &&
        reconcileOtaBoot(journal, observation).action == expected_action &&
        otaPartitionIdentityEqual(observation.running_partition,
                                  observation.boot_partition) &&
        observation.running_state == OtaPlatformImageState::Valid &&
        observation.running_image.state == OtaPlatformImageState::Valid &&
        imageIdentityEqual(lease_, observation.running_image) &&
        observation.protected_state.status == OtaProtectedStateStatus::Loaded &&
        observation.protected_state.board_identity_provisioned &&
        CryptoProvider::constantTimeEqual(
            lease_.board_id, observation.protected_state.board_id,
            sizeof(lease_.board_id)) &&
        !observation.protected_state.ota_pending_confirmation &&
        observation.protected_state.installed_software_version ==
            lease_.persistent_installed_software_version &&
        observation.protected_state.minimum_secure_version ==
            lease_.persistent_minimum_secure_version &&
        observation.protected_state.active_generation ==
            lease_.persistent_state_generation &&
        CryptoProvider::constantTimeEqual(
            observation.protected_state.active_digest,
            lease_.persistent_state_digest,
            sizeof(lease_.persistent_state_digest));
}

void OtaMaintenanceLeaseManager::release() {
    CryptoProvider::secureZero(&lease_, sizeof(lease_));
    CryptoProvider::secureZero(&source_contract_, sizeof(source_contract_));
}

const OtaMaintenanceLease &OtaMaintenanceLeaseManager::lease() const {
    return lease_;
}

const OtaImageContract &OtaMaintenanceLeaseManager::sourceContract() const {
    return source_contract_;
}

} // namespace production
} // namespace rangelink
